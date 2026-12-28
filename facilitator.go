package nano

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"go-micro.dev/v6/wrapper/x402"
)

// Facilitator verifies and settles nano:mainnet "exact" payments against your
// own node. It implements x402.Facilitator and x402.Settler.
//
// Verify only reads. Settle re-checks the payment against the requirements it
// is given and then claims the block, so a payment is consumed once, only for
// requirements it satisfies, and never by a check that failed half way.
type Facilitator struct {
	v      *Verifier
	payTo  string
	claims ClaimStore
}

// NewFacilitator returns a facilitator for payments to payTo, checked against
// the node at rpcURL (https, or http to a loopback or private address).
// Claims must be shared by every server that accepts payments to payTo.
func NewFacilitator(rpcURL, payTo string, claims ClaimStore) (*Facilitator, error) {
	acct := canonicalAccount(payTo)
	if acct == "" {
		return nil, fmt.Errorf("nano: pay-to account: %w", ErrInvalidAccount)
	}
	if err := checkRPCURL(rpcURL); err != nil {
		return nil, err
	}
	if claims == nil {
		return nil, errors.New("nano: a claim store is required")
	}
	return &Facilitator{
		v: &Verifier{
			RPCURL: rpcURL,
			MaxAge: 15 * time.Minute,
			Client: &http.Client{Timeout: 5 * time.Second},
			Now:    time.Now,
		},
		payTo:  acct,
		claims: claims,
	}, nil
}

// Verifier exposes the node checker, e.g. to change MaxAge or the HTTP client.
func (f *Facilitator) Verifier() *Verifier { return f.v }

// PaymentPayload is the JSON a nano:mainnet payment carries, base64-encoded,
// in the X-PAYMENT header.
type PaymentPayload struct {
	X402Version int    `json:"x402Version"`
	Scheme      string `json:"scheme"`
	Network     string `json:"network"`
	Payload     struct {
		OrderID string `json:"orderId"`
		Block   string `json:"block"`
	} `json:"payload"`
}

var errInvalidPayload = errors.New("nano: payment payload is not a nano:mainnet exact payment")

func decodePayload(payment string) (*PaymentPayload, error) {
	payment = strings.TrimSpace(payment)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		raw, err := enc.DecodeString(payment)
		if err != nil {
			continue
		}
		var p PaymentPayload
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, errInvalidPayload
		}
		if p.Scheme != Scheme || x402.NormalizeNetwork(p.Network) != Network {
			return nil, errInvalidPayload
		}
		return &p, nil
	}
	return nil, errInvalidPayload
}

// check validates the requirements and the payment, without claiming.
func (f *Facilitator) check(ctx context.Context, payment string, req x402.Requirements) (*Payment, *PaymentPayload, string, error) {
	if x402.NormalizeNetwork(req.Network) != Network || req.Scheme != Scheme {
		return nil, nil, "nano: requirements are not nano:mainnet exact", nil
	}
	if canonicalAccount(req.PayTo) != f.payTo {
		return nil, nil, "nano: requirements pay-to is not this facilitator's account", nil
	}
	price, err := ParseRaw(req.MaxAmountRequired)
	if err != nil || price.Sign() <= 0 {
		return nil, nil, "nano: requirements amount is not a positive raw amount", nil
	}
	p, err := decodePayload(payment)
	if err != nil {
		return nil, nil, err.Error(), nil
	}
	paid, err := f.v.Check(ctx, p.Payload.OrderID, p.Payload.Block, f.payTo, price)
	if err != nil {
		if isRefusal(err) {
			return nil, nil, err.Error(), nil
		}
		return nil, nil, "", err
	}
	if f.claims.Claimed(paid.BlockHash) {
		return nil, nil, ErrAlreadyClaimed.Error(), nil
	}
	return paid, p, "", nil
}

// Verify reports whether payment satisfies req. It records nothing.
func (f *Facilitator) Verify(ctx context.Context, payment string, req x402.Requirements) (x402.Result, error) {
	paid, _, reason, err := f.check(ctx, payment, req)
	if err != nil || paid == nil {
		return x402.Result{Reason: reason}, err
	}
	return x402.Result{Valid: true, Payer: paid.Payer}, nil
}

// Settle re-checks payment against req and claims its block. A payment is
// settled once; requirements it does not satisfy never consume it.
func (f *Facilitator) Settle(ctx context.Context, payment string, req x402.Requirements) (x402.Result, error) {
	paid, _, reason, err := f.check(ctx, payment, req)
	if err != nil || paid == nil {
		return x402.Result{Reason: reason}, err
	}
	if err := f.claims.Claim(paid.BlockHash, paid.OrderID); err != nil {
		if errors.Is(err, ErrAlreadyClaimed) {
			return x402.Result{Reason: err.Error()}, nil
		}
		return x402.Result{}, err
	}
	return x402.Result{Valid: true, Payer: paid.Payer, Settlement: paid.BlockHash}, nil
}

func isRefusal(err error) bool {
	for _, e := range []error{
		ErrAlreadyClaimed, ErrInvalidOrderID, ErrInvalidBlockID, ErrNotConfirmed,
		ErrWrongPayTo, ErrWrongAmount, ErrNotBound, ErrTooOld, ErrInvalidAccount, ErrInvalidAmount,
	} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// Config returns an x402.Config for a Nano paywall: network, asset, binding
// and the facilitator, with settlement required. Set Amount or Amounts in raw
// (see RawFromXNO).
func Config(payTo string, fac *Facilitator) x402.Config {
	return x402.Config{
		PayTo:             payTo,
		Network:           Network,
		Asset:             Asset,
		Extra:             map[string]string{"binding": Binding},
		Facilitator:       fac,
		RequireSettlement: true,
	}
}
