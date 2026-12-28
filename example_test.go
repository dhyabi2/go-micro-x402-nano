package nano_test

import (
	"context"
	"fmt"
	"log"
	"math/big"
	"net/http"

	nano "github.com/dhyabi2/go-micro-x402-nano"
	"go-micro.dev/v6/wrapper/x402"
)

// A paywall: 0.001 XNO per request to /report, checked against your own node.
func Example_server() {
	claims, err := nano.OpenFileClaimStore("/var/lib/myservice/nano-claims")
	if err != nil {
		log.Fatal(err)
	}
	defer claims.Close()
	payTo := "nano_1111111111111111111111111111111111111111111111111111hifc8npp" // your account
	fac, err := nano.NewFacilitator("http://127.0.0.1:7076", payTo, claims)
	if err != nil {
		log.Fatal(err)
	}
	price, _ := nano.RawFromXNO("0.001")
	cfg := nano.Config(payTo, fac)
	cfg.Amount = price.String()
	report := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "paid content") })
	http.Handle("/report", x402.Middleware(cfg)(report))
}

// A buyer: the Sender is your wallet; it sends exactly the amount, with the
// given representative, and returns the block hash once it is confirmed.
func Example_client() {
	var send nano.Sender = func(ctx context.Context, payTo string, amountRaw *big.Int, representative string) (string, error) {
		return "", fmt.Errorf("plug in your wallet here")
	}
	budget, _ := nano.RawFromXNO("0.05")
	c := &nano.Client{Payer: nano.Payer{Send: send}, Budget: budget}
	req, _ := http.NewRequest(http.MethodGet, "https://api.example.com/report", nil)
	if _, err := c.Do(req); err != nil {
		// A *nano.PaidError means the XNO left the wallet: retry with
		// c.Resend(req, err.Payment), never pay again.
		log.Println(err)
	}
}
