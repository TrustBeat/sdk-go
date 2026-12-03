package trustbeat

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"
)

// ── EU Digital Identity Verification (EUDI Wallet) ──

// IdentitySession is a new OpenID4VP session (POST /v1/identity/sessions).
//
// Show QRCodePayload (an openid4vp:// link) as a QR code for cross-device, or open it on the
// user's phone for same-device (with RedirectURI). Sessions expire after 5 minutes and accept one
// wallet response.
type IdentitySession struct {
	ID            string `json:"session_id"`
	QRCodePayload string `json:"qr_code_payload"`
	ExpiresAt     string `json:"expires_at"` // ISO 8601
	State         string `json:"state"`      // PENDING
	ClientID      string `json:"client_id"`  // TrustBeat's verifier id, x509_hash:…
	RequestURI    string `json:"request_uri"`
	ResponseMode  string `json:"response_mode"` // DIRECT_POST_JWT | DIRECT_POST
}

// IdentitySessionResult is the state of an identity session (GET /v1/identity/sessions/{id}).
//
// State is PENDING, COMPLETED, FAILED or EXPIRED. Claims holds the verified, typed claims of a
// completed session (map[string]any and []any for structured PID claims such as address and
// nationalities); Reason the FailureReason of a failed one (e.g. UNTRUSTED_ISSUER, WALLET_ERROR
// when the user declined).
type IdentitySessionResult struct {
	ID     string `json:"session_id"`
	State  string `json:"state"`
	Result struct {
		Status string         `json:"status"` // SUCCESS | FAILURE
		Claims map[string]any `json:"claims"`
		Reason string         `json:"reason"`
	} `json:"result"`
}

// Verified reports whether the wallet presented a credential that passed every check.
func (r *IdentitySessionResult) Verified() bool {
	return r.State == "COMPLETED" && r.Result.Status == "SUCCESS"
}

// Finished reports whether the session no longer waits for the wallet.
func (r *IdentitySessionResult) Finished() bool { return r.State != "PENDING" }

// IdentitySessionOptions are optional fields of CreateIdentitySession; zero values are not sent.
type IdentitySessionOptions struct {
	// Claims to request instead of the default set; every one must be presented.
	Claims []string
	// RedirectURI enables the same-device flow (recommended): your https page the wallet returns the
	// user to, with #response_code=… appended. The result is then only released with that code.
	RedirectURI string
	// ResponseMode is DIRECT_POST_JWT (default, encrypted, HAIP) or DIRECT_POST.
	ResponseMode string
	// TransactionData is OpenID4VP transaction data the wallet signs into the presentation.
	TransactionData []map[string]any
}

// CreateIdentitySession starts an OpenID4VP 1.0 session asking the user's EU Digital Identity
// Wallet for a credential. credTypes: SD_JWT_VC (EUDI PID as SD-JWT VC), PID_MDOC (PID as ISO
// mdoc), MDL_CBOR (mobile driving licence), JWT_VC; with several, the wallet presents any one.
// opts may be nil. An unknown type or claim name is a *TrustBeatError with Status 400 and
// ErrorCode "invalid_request".
func (c *Client) CreateIdentitySession(ctx context.Context, credTypes []string, opts *IdentitySessionOptions) (*IdentitySession, error) {
	if len(credTypes) == 0 {
		return nil, errors.New("trustbeat: credTypes must name at least one credential type")
	}
	body := map[string]any{"cred_types": credTypes}
	if opts != nil {
		if opts.Claims != nil {
			body["claims"] = opts.Claims
		}
		if opts.RedirectURI != "" {
			body["redirect_uri"] = opts.RedirectURI
		}
		if opts.ResponseMode != "" {
			body["response_mode"] = opts.ResponseMode
		}
		if opts.TransactionData != nil {
			body["transaction_data"] = opts.TransactionData
		}
	}
	var s IdentitySession
	if err := c.post(ctx, "/identity/sessions", body, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// GetIdentitySession returns the current state of an identity session, with the verified claims
// once it is completed. responseCode is, for a session created with RedirectURI, the response_code
// from the redirect's fragment; pass "" otherwise. Without it a completed same-device session is a
// *TrustBeatError with Status 403 and ErrorCode "response_code_required".
func (c *Client) GetIdentitySession(ctx context.Context, sessionID, responseCode string) (*IdentitySessionResult, error) {
	path := "/identity/sessions/" + url.PathEscape(sessionID)
	if responseCode != "" {
		path += "?response_code=" + url.QueryEscape(responseCode)
	}
	var r IdentitySessionResult
	if err := c.get(ctx, path, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// IdentitySessionWait polls until the session is no longer PENDING, then returns it — completed,
// failed or expired; check Verified. Meant for the cross-device (QR) flow; for same-device read the
// result on your redirect page with the response_code instead. opts may be nil (defaults: 330 s
// timeout — a session ends by itself after 5 minutes — and a 2 s poll interval). Respects ctx.
func (c *Client) IdentitySessionWait(ctx context.Context, sessionID, responseCode string, opts *WaitOptions) (*IdentitySessionResult, error) {
	timeout, poll := 330*time.Second, 2*time.Second
	if opts != nil {
		if opts.Timeout > 0 {
			timeout = opts.Timeout
		}
		if opts.PollInterval > 0 {
			poll = opts.PollInterval
		}
	}
	deadline := time.Now().Add(timeout)
	for {
		r, err := c.GetIdentitySession(ctx, sessionID, responseCode)
		if err != nil {
			return nil, err
		}
		if r.Finished() {
			return r, nil
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, fmt.Errorf("trustbeat: IdentitySessionWait timed out after %v for %s", timeout, sessionID)
		}
		if err := c.sleep(ctx, min(poll, remaining)); err != nil {
			return nil, err
		}
	}
}
