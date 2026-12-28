package nano

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"

	"go-micro.dev/v6/wrapper/x402"
)

// Sender sends exactly amountRaw from your wallet to payTo, with representative
// set on the send block, and returns the block hash once the block is
// confirmed. This package never holds a key: plug in your own wallet here.
type Sender func(ctx context.Context, payTo string, amountRaw *big.Int, representative string) (blockHash string, err error)

// Payer pays nano:mainnet requirements through a Sender. It implements
// x402.Payer. Each payment binds itself with a fresh order id, so paying
// changes the sending account's representative until its next block; use a
// dedicated spending account.
type Payer struct {
	Send Sender
}

// Pay sends the exact price and returns the X-PAYMENT header value.
func (p Payer) Pay(ctx context.Context, req x402.Requirements) (string, error) {
	if p.Send == nil {
		return "", errors.New("nano: Payer has no Sender")
	}
	if x402.NormalizeNetwork(req.Network) != Network || req.Scheme != Scheme {
		return "", fmt.Errorf("nano: cannot pay %s %s", req.Scheme, req.Network)
	}
	payTo := canonicalAccount(req.PayTo)
	if payTo == "" {
		return "", fmt.Errorf("nano: pay-to: %w", ErrInvalidAccount)
	}
	price, err := ParseRaw(req.MaxAmountRequired)
	if err != nil || price.Sign() <= 0 {
		return "", ErrInvalidAmount
	}
	orderID, err := NewOrderID()
	if err != nil {
		return "", err
	}
	hash, err := p.Send(ctx, payTo, new(big.Int).Set(price), CommitmentAccount(orderID, payTo, price.String()))
	if err != nil {
		return "", err
	}
	return EncodePayment(orderID, hash), nil
}

// EncodePayment builds the X-PAYMENT header value for a sent block.
func EncodePayment(orderID, blockHash string) string {
	var p PaymentPayload
	p.X402Version = x402.Version
	p.Scheme = Scheme
	p.Network = Network
	p.Payload.OrderID = orderID
	p.Payload.Block = strings.ToUpper(blockHash)
	raw, _ := json.Marshal(p)
	return base64.StdEncoding.EncodeToString(raw)
}

// PaidError means XNO was sent but the server did not accept the payment
// (a network error, or a 402 on the retry). Retry with Client.Resend and the
// same Payment instead of paying again.
type PaidError struct {
	Payment  string
	Resource string
	Err      error
}

func (e *PaidError) Error() string {
	return fmt.Sprintf("nano: paid for %s but the request did not complete: %v", e.Resource, e.Err)
}

func (e *PaidError) Unwrap() error { return e.Err }

// Client is an x402 HTTP client for Nano prices. Nano amounts are raw units
// (1 XNO = 10^30 raw), far past int64, so it keeps amounts and the budget in
// big.Int; x402.Client's int64 amount refuses any practical XNO price.
//
// Unlike x402.Client, a payment is never rolled back out of the budget once
// Pay has returned: the XNO has left the wallet.
type Client struct {
	HTTP  *http.Client
	Payer x402.Payer
	// Budget caps the total raw this client pays; nil means no cap.
	Budget *big.Int

	mu    sync.Mutex
	spent big.Int
}

// Spent returns the raw amount paid so far.
func (c *Client) Spent() *big.Int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return new(big.Int).Set(&c.spent)
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

type challenge struct {
	Accepts []x402.Requirements `json:"accepts"`
}

// Do sends req; on a 402 offering nano:mainnet exact it pays once and retries.
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	body, err := readBody(req)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil || resp.StatusCode != http.StatusPaymentRequired {
		return resp, err
	}
	var ch challenge
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&ch)
	resp.Body.Close()
	reqd, ok := pick(ch.Accepts)
	if !ok {
		return nil, errors.New("nano: 402 offered no nano:mainnet exact payment")
	}
	amount, err := ParseRaw(reqd.MaxAmountRequired)
	if err != nil || amount.Sign() <= 0 {
		return nil, fmt.Errorf("nano: refusing to pay %s: invalid amount %q", reqd.Resource, reqd.MaxAmountRequired)
	}
	c.mu.Lock()
	next := new(big.Int).Add(&c.spent, amount)
	if c.Budget != nil && next.Cmp(c.Budget) > 0 {
		spent := new(big.Int).Set(&c.spent)
		c.mu.Unlock()
		return nil, fmt.Errorf("nano: paying %s raw for %s would exceed the budget (spent %s of %s)", amount, reqd.Resource, spent, c.Budget)
	}
	c.spent.Set(next) // reserved; released only if nothing was sent
	c.mu.Unlock()
	if c.Payer == nil {
		c.release(amount)
		return nil, errors.New("nano: payment required but no Payer configured")
	}
	payment, err := c.Payer.Pay(req.Context(), reqd)
	if err != nil {
		// A Sender that fails may still have sent; keep the reservation
		// only when it says so via PaidError.
		var pe *PaidError
		if !errors.As(err, &pe) {
			c.release(amount)
		}
		return nil, fmt.Errorf("nano: pay: %w", err)
	}
	resp2, err := c.resend(req, body, payment)
	if err != nil {
		return nil, &PaidError{Payment: payment, Resource: reqd.Resource, Err: err}
	}
	if resp2.StatusCode == http.StatusPaymentRequired {
		resp2.Body.Close()
		return nil, &PaidError{Payment: payment, Resource: reqd.Resource, Err: errors.New("server answered 402 to the payment")}
	}
	return resp2, nil
}

// Resend repeats req with an already-made payment (from a PaidError).
func (c *Client) Resend(req *http.Request, payment string) (*http.Response, error) {
	body, err := readBody(req)
	if err != nil {
		return nil, err
	}
	return c.resend(req, body, payment)
}

func (c *Client) resend(req *http.Request, body []byte, payment string) (*http.Response, error) {
	var rbody io.Reader
	if body != nil {
		rbody = bytes.NewReader(body)
	}
	retry, err := http.NewRequestWithContext(req.Context(), req.Method, req.URL.String(), rbody)
	if err != nil {
		return nil, err
	}
	for k, v := range req.Header {
		retry.Header[k] = v
	}
	retry.Header.Set(x402.PaymentHeader, payment)
	return c.httpClient().Do(retry)
}

func (c *Client) release(amount *big.Int) {
	c.mu.Lock()
	c.spent.Sub(&c.spent, amount)
	c.mu.Unlock()
}

func pick(accepts []x402.Requirements) (x402.Requirements, bool) {
	for _, r := range accepts {
		if x402.NormalizeNetwork(r.Network) == Network && r.Scheme == Scheme {
			return r, true
		}
	}
	return x402.Requirements{}, false
}

func readBody(req *http.Request) ([]byte, error) {
	if req.Body == nil {
		return nil, nil
	}
	b, err := io.ReadAll(req.Body)
	req.Body.Close()
	if err != nil {
		return nil, err
	}
	req.Body = io.NopCloser(bytes.NewReader(b))
	return b, nil
}
