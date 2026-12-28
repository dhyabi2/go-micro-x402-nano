package nano

import (
	"context"
	"errors"
	"math/big"
	"os"
	"testing"
)

// TestLiveNodeShape reads one real send block from a node, to check that the
// fields Check relies on have the shape a node really returns. It runs only
// when NANO_LIVE_RPC is set, e.g.:
//
//	NANO_LIVE_RPC=https://your-node/rpc \
//	NANO_LIVE_BLOCK=<send hash> NANO_LIVE_PAYTO=<its destination> NANO_LIVE_AMOUNT=<raw> go test -run Live
//
// A real block was not made with an order id, so the expected outcome is that
// every check up to the binding passes and the binding refuses it.
func TestLiveNodeShape(t *testing.T) {
	rpc := os.Getenv("NANO_LIVE_RPC")
	if rpc == "" {
		t.Skip("NANO_LIVE_RPC not set")
	}
	amount, ok := new(big.Int).SetString(os.Getenv("NANO_LIVE_AMOUNT"), 10)
	if !ok {
		t.Fatal("NANO_LIVE_AMOUNT is not a raw amount")
	}
	v := &Verifier{RPCURL: rpc}
	order, _ := NewOrderID()
	_, err := v.Check(context.Background(), order, os.Getenv("NANO_LIVE_BLOCK"), os.Getenv("NANO_LIVE_PAYTO"), amount)
	if !errors.Is(err, ErrNotBound) {
		t.Fatalf("Check = %v, want ErrNotBound (all earlier checks passing)", err)
	}
}
