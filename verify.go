package nano

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Refusals: a payment that does not satisfy the requirements. The facilitator
// reports these as an invalid payment, not as an error.
var (
	ErrNotConfirmed   = errors.New("nano: block is not a confirmed send")
	ErrWrongPayTo     = errors.New("nano: block does not pay the required account")
	ErrWrongAmount    = errors.New("nano: block amount is not the exact price")
	ErrNotBound       = errors.New("nano: block representative does not commit to this order")
	ErrTooOld         = errors.New("nano: block is older than the payment window")
	ErrInvalidBlockID = errors.New("nano: invalid block hash")
)

const maxRPCResponse = 64 << 10

// Verifier checks a send block against a node. It never writes anything.
type Verifier struct {
	RPCURL string
	// MaxAge refuses blocks the node first saw longer ago than this.
	// Zero disables the check.
	MaxAge time.Duration
	Client *http.Client
	Now    func() time.Time
}

// Payment is a send block that passed Check.
type Payment struct {
	BlockHash string
	Payer     string
	PayTo     string
	AmountRaw string
	OrderID   string
}

func checkRPCURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("nano: invalid node RPC URL")
	}
	if u.User != nil {
		return errors.New("nano: put node credentials in a header, not the RPC URL")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if host == "localhost" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && (ip.IsLoopback() || ip.IsPrivate()) {
			return nil
		}
		return errors.New("nano: node RPC URL must be https unless it is loopback or private")
	default:
		return errors.New("nano: invalid node RPC URL scheme")
	}
}

type blockInfo struct {
	Error          string `json:"error"`
	BlockAccount   string `json:"block_account"`
	Amount         string `json:"amount"`
	Confirmed      string `json:"confirmed"`
	Subtype        string `json:"subtype"`
	LocalTimestamp string `json:"local_timestamp"`
	Contents       struct {
		Type           string `json:"type"`
		Representative string `json:"representative"`
		LinkAsAccount  string `json:"link_as_account"`
	} `json:"contents"`
}

// Check asks the node for blockHash and returns the payment if it is a
// confirmed send of exactly priceRaw to payTo whose representative commits to
// orderID. It does not record anything; claiming is the caller's job.
func (v *Verifier) Check(ctx context.Context, orderID, blockHash, payTo string, priceRaw *big.Int) (*Payment, error) {
	if priceRaw == nil || priceRaw.Sign() <= 0 {
		return nil, ErrInvalidAmount
	}
	payTo = canonicalAccount(payTo)
	if payTo == "" {
		return nil, ErrInvalidAccount
	}
	if !ValidOrderID(orderID) {
		return nil, ErrInvalidOrderID
	}
	blockHash = strings.ToUpper(strings.TrimSpace(blockHash))
	if !blockHashPattern.MatchString(blockHash) {
		return nil, ErrInvalidBlockID
	}
	info, err := v.blockInfo(ctx, blockHash)
	if err != nil {
		return nil, err
	}
	if info.Confirmed != "true" || info.Subtype != "send" || info.Contents.Type != "state" {
		return nil, ErrNotConfirmed
	}
	if canonicalAccount(info.Contents.LinkAsAccount) != payTo {
		return nil, ErrWrongPayTo
	}
	price := priceRaw.String()
	amount, err := ParseRaw(info.Amount)
	if err != nil || amount.Cmp(priceRaw) != 0 {
		return nil, ErrWrongAmount
	}
	if canonicalAccount(info.Contents.Representative) != CommitmentAccount(orderID, payTo, price) {
		return nil, ErrNotBound
	}
	if v.MaxAge > 0 {
		ts, err := strconv.ParseInt(info.LocalTimestamp, 10, 64)
		if err != nil || ts <= 0 || v.now().Sub(time.Unix(ts, 0)) > v.MaxAge {
			return nil, ErrTooOld
		}
	}
	payer := canonicalAccount(info.BlockAccount)
	if payer == "" {
		return nil, fmt.Errorf("nano: block account: %w", ErrInvalidAccount)
	}
	return &Payment{BlockHash: blockHash, Payer: payer, PayTo: payTo, AmountRaw: price, OrderID: orderID}, nil
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

func (v *Verifier) blockInfo(ctx context.Context, hash string) (*blockInfo, error) {
	body, _ := json.Marshal(map[string]string{"action": "block_info", "json_block": "true", "hash": hash})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.RPCURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	client := v.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("nano: node RPC: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("nano: node RPC status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRPCResponse+1))
	if err != nil {
		return nil, fmt.Errorf("nano: node RPC: %w", err)
	}
	if len(raw) > maxRPCResponse {
		return nil, errors.New("nano: node RPC response too large")
	}
	var info blockInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		return nil, fmt.Errorf("nano: node RPC: %w", err)
	}
	if info.Error != "" {
		return nil, ErrNotConfirmed // e.g. "Block not found"
	}
	return &info, nil
}
