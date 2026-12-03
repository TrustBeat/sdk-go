package trustbeat_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/TrustBeat/sdk-go"
)

const idCreated = `{"session_id":"01SES","state":"PENDING","expires_at":"2026-11-28T10:05:00Z",` +
	`"qr_code_payload":"openid4vp://?client_id=x509_hash%3Aabc&request_uri=https%3A%2F%2Fapi.trustbeat.eu%2Frequest%2F01SES",` +
	`"client_id":"x509_hash:abc","request_uri":"https://api.trustbeat.eu/request/01SES","response_mode":"DIRECT_POST_JWT"}`
const idPending = `{"session_id":"01SES","state":"PENDING"}`
const idCompleted = `{"session_id":"01SES","state":"COMPLETED","result":{"status":"SUCCESS",` +
	`"claims":{"given_name":"Erika","address":{"locality":"Berlin"},"nationalities":["DE"]}}}`
const idFailed = `{"session_id":"01SES","state":"FAILED","result":{"status":"FAILURE","reason":"UNTRUSTED_ISSUER"}}`

type idReply struct {
	status int
	body   string
}

// idServer answers request n with replies[n] (the last one repeats) and records the requests.
func idServer(t *testing.T, replies ...idReply) (*trustbeat.Client, *[]spCall, *[]time.Duration) {
	t.Helper()
	calls := &[]spCall{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		*calls = append(*calls, spCall{r.Method, r.URL.RequestURI(), r.Header.Get("Content-Type"), b})
		rep := replies[min(len(*calls)-1, len(replies)-1)]
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(rep.status)
		w.Write([]byte(rep.body)) //nolint:errcheck
	}))
	t.Cleanup(srv.Close)
	c, err := trustbeat.NewClient("tb_live_test", trustbeat.WithBaseURL(srv.URL+"/v1"))
	if err != nil {
		t.Fatal(err)
	}
	sleeps := &[]time.Duration{}
	trustbeat.SetSleep(c, func(_ context.Context, d time.Duration) error { *sleeps = append(*sleeps, d); return nil })
	return c, calls, sleeps
}

func TestCreateIdentitySessionSendsOnlyGivenFields(t *testing.T) {
	c, calls, _ := idServer(t, idReply{201, idCreated})
	s, err := c.CreateIdentitySession(context.Background(), []string{"SD_JWT_VC", "PID_MDOC"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	call := (*calls)[0]
	if call.method != "POST" || call.uri != "/v1/identity/sessions" {
		t.Fatalf("got %s %s", call.method, call.uri)
	}
	sameJSON(t, call.body, []byte(`{"cred_types":["SD_JWT_VC","PID_MDOC"]}`))
	if s.ID != "01SES" || s.ClientID != "x509_hash:abc" || s.ResponseMode != "DIRECT_POST_JWT" ||
		!strings.HasPrefix(s.QRCodePayload, "openid4vp://") {
		t.Fatalf("session: %+v", s)
	}
}

func TestCreateIdentitySessionMapsEveryOption(t *testing.T) {
	c, calls, _ := idServer(t, idReply{201, idCreated})
	_, err := c.CreateIdentitySession(context.Background(), []string{"SD_JWT_VC"}, &trustbeat.IdentitySessionOptions{
		Claims: []string{"given_name"}, RedirectURI: "https://shop.example/done", ResponseMode: "DIRECT_POST",
		TransactionData: []map[string]any{{"type": "payment"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sameJSON(t, (*calls)[0].body, []byte(`{"cred_types":["SD_JWT_VC"],"claims":["given_name"],`+
		`"redirect_uri":"https://shop.example/done","response_mode":"DIRECT_POST","transaction_data":[{"type":"payment"}]}`))
}

func TestCreateIdentitySessionNeedsACredentialType(t *testing.T) {
	c, calls, _ := idServer(t, idReply{201, idCreated})
	if _, err := c.CreateIdentitySession(context.Background(), nil, nil); err == nil {
		t.Fatal("expected an error")
	}
	if len(*calls) != 0 {
		t.Fatal("no request expected")
	}
}

func TestCreateIdentitySessionInvalidRequestCarriesItsCode(t *testing.T) {
	c, _, _ := idServer(t, idReply{400, `{"error":{"code":"invalid_request","message":"unknown claim"}}`})
	_, err := c.CreateIdentitySession(context.Background(), []string{"SD_JWT_VC"}, nil)
	var tbe *trustbeat.TrustBeatError
	if !errors.As(err, &tbe) || tbe.Status != 400 || tbe.ErrorCode != "invalid_request" {
		t.Fatalf("got %v", err)
	}
}

func TestGetIdentitySessionCompletedHasTypedClaims(t *testing.T) {
	c, _, _ := idServer(t, idReply{200, idCompleted})
	r, err := c.GetIdentitySession(context.Background(), "01SES", "")
	if err != nil {
		t.Fatal(err)
	}
	if !r.Verified() || !r.Finished() || r.Result.Reason != "" {
		t.Fatalf("result: %+v", r)
	}
	if !reflect.DeepEqual(r.Result.Claims["address"], map[string]any{"locality": "Berlin"}) ||
		!reflect.DeepEqual(r.Result.Claims["nationalities"], []any{"DE"}) {
		t.Fatalf("claims: %v", r.Result.Claims)
	}
}

func TestGetIdentitySessionFailedHasAReason(t *testing.T) {
	c, _, _ := idServer(t, idReply{200, idFailed})
	r, err := c.GetIdentitySession(context.Background(), "01SES", "")
	if err != nil {
		t.Fatal(err)
	}
	if r.Verified() || !r.Finished() || r.Result.Reason != "UNTRUSTED_ISSUER" || r.Result.Claims != nil {
		t.Fatalf("result: %+v", r)
	}
}

func TestGetIdentitySessionPendingIsNotFinished(t *testing.T) {
	c, _, _ := idServer(t, idReply{200, idPending})
	r, err := c.GetIdentitySession(context.Background(), "01SES", "")
	if err != nil {
		t.Fatal(err)
	}
	if r.Finished() || r.Verified() {
		t.Fatalf("result: %+v", r)
	}
}

func TestGetIdentitySessionEncodesTheResponseCode(t *testing.T) {
	c, calls, _ := idServer(t, idReply{200, idCompleted})
	if _, err := c.GetIdentitySession(context.Background(), "01 SES", "a+b/c"); err != nil {
		t.Fatal(err)
	}
	if got := (*calls)[0].uri; got != "/v1/identity/sessions/01%20SES?response_code=a%2Bb%2Fc" {
		t.Fatalf("uri %s", got)
	}
}

func TestGetIdentitySessionSameDeviceWithoutCode(t *testing.T) {
	c, _, _ := idServer(t, idReply{403, `{"error":{"code":"response_code_required","message":"pass it"}}`})
	_, err := c.GetIdentitySession(context.Background(), "01SES", "")
	var tbe *trustbeat.TrustBeatError
	if !errors.As(err, &tbe) || tbe.Status != 403 || tbe.ErrorCode != "response_code_required" {
		t.Fatalf("got %v", err)
	}
}

func TestGetIdentitySessionUnknown(t *testing.T) {
	c, _, _ := idServer(t, idReply{404, `{}`})
	_, err := c.GetIdentitySession(context.Background(), "nope", "")
	var nf *trustbeat.NotFoundError
	if !errors.As(err, &nf) {
		t.Fatalf("got %v", err)
	}
}

func TestIdentitySessionWaitPollsUntilFinished(t *testing.T) {
	c, calls, sleeps := idServer(t, idReply{200, idPending}, idReply{200, idPending}, idReply{200, idCompleted})
	r, err := c.IdentitySessionWait(context.Background(), "01SES", "", &trustbeat.WaitOptions{PollInterval: 1500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Verified() || len(*calls) != 3 ||
		!reflect.DeepEqual(*sleeps, []time.Duration{1500 * time.Millisecond, 1500 * time.Millisecond}) {
		t.Fatalf("verified=%v calls=%d sleeps=%v", r.Verified(), len(*calls), *sleeps)
	}
}

func TestIdentitySessionWaitReturnsExpired(t *testing.T) {
	c, _, sleeps := idServer(t, idReply{200, `{"session_id":"01SES","state":"EXPIRED"}`})
	r, err := c.IdentitySessionWait(context.Background(), "01SES", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.State != "EXPIRED" || r.Verified() || len(*sleeps) != 0 {
		t.Fatalf("result %+v sleeps %v", r, *sleeps)
	}
}

func TestIdentitySessionWaitTimesOut(t *testing.T) {
	c, _, _ := idServer(t, idReply{200, idPending})
	_, err := c.IdentitySessionWait(context.Background(), "01SES", "", &trustbeat.WaitOptions{Timeout: time.Nanosecond})
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("got %v", err)
	}
}

// The JSON field names match the API (session_id → ID).
func TestIdentitySessionJSONNames(t *testing.T) {
	var s trustbeat.IdentitySession
	if err := json.Unmarshal([]byte(idCreated), &s); err != nil || s.ID != "01SES" || s.RequestURI == "" {
		t.Fatalf("%v %+v", err, s)
	}
}
