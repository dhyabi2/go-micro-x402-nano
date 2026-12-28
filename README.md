# go-micro-x402-nano

[Nano (XNO)](https://nano.org) payments for [Go Micro](https://github.com/micro/go-micro)'s x402 wrapper (`go-micro.dev/v6/wrapper/x402`). Your own Nano node checks each payment. There is no hosted facilitator, the package holds no keys, and a payment is accepted once.

- **Network / scheme:** `nano:mainnet` / `exact`. Amounts are raw (1 XNO = 10^30 raw).
- **Server:** `Facilitator` implements `x402.Facilitator` and `x402.Settler`. Use it with the stock `x402.Middleware` or `Config.Require`.
- **Client:** `Client` plus `Payer`, for a wallet you plug in. Nano prices do not fit `x402.Client`, which keeps amounts in `int64`; see [Limits](#limits).
- **Maintainer:** [@dhyabi2](https://github.com/dhyabi2). **License:** MIT. **Go Micro:** v6, tested with v6.19.0. **Go:** 1.26+.

## Install

```
go get github.com/dhyabi2/go-micro-x402-nano
```

## Server

```go
claims, _ := nano.OpenFileClaimStore("/var/lib/myservice/nano-claims")
fac, _ := nano.NewFacilitator("http://127.0.0.1:7076", payTo, claims)

price, _ := nano.RawFromXNO("0.001")
cfg := nano.Config(payTo, fac) // network, asset, binding, facilitator, RequireSettlement
cfg.Amount = price.String()

http.Handle("/report", x402.Middleware(cfg)(reportHandler))
```

A request without payment gets a 402 offering `nano:mainnet`/`exact`, with `payTo`, `maxAmountRequired` in raw and `extra.binding = "xno-binding/v1/rep"`.

The node URL must be `https`, or plain `http` to a loopback or private address. The facilitator only calls `block_info`, so it needs no wallet and no key on the node.

## Client

```go
send := func(ctx context.Context, payTo string, amountRaw *big.Int, representative string) (string, error) {
	// Your wallet: send exactly amountRaw to payTo, with this representative on the
	// send block, and return the block hash once the block is confirmed.
}
budget, _ := nano.RawFromXNO("0.05")
c := &nano.Client{Payer: nano.Payer{Send: send}, Budget: budget}
resp, err := c.Do(req)
var paid *nano.PaidError
if errors.As(err, &paid) {
	resp, err = c.Resend(req, paid.Payment) // the XNO already left: retry, never pay twice
}
```

`Client` keeps amounts and the budget in `big.Int`. Once `Pay` returns, the spend is never rolled back, because the XNO has left the wallet. A failed retry is reported as a `*PaidError` that carries the payment.

## How a payment is bound

1. The payer generates a random 128-bit order id.
2. It sends exactly the price to `payTo`. On that send block it sets the representative to `nano_` + SHA-256(`"xno-binding/v1/rep|" + orderId + "|" + payTo + "|" + priceRaw`).
3. It sends `{"orderId", "block"}` (base64 JSON) in `X-PAYMENT`.

The facilitator then asks the node for the block and checks that it is:

- a confirmed `send` state block;
- to `payTo`;
- for exactly the price;
- carrying the commitment for that order id;
- seen within `MaxAge` (15 minutes by default).

Only the hash is on the ledger. The order id stays secret until the payer presents it, so someone who sees the block on chain cannot claim it first.

`Verify` only reads. `Settle` re-runs every check against the requirements it receives, then claims the block and order in the claim store. As a result:

- requirements that differ in network, scheme, recipient or amount never consume a payment;
- a node failure is an error, not a refusal;
- a payment settles once, across restarts when `FileClaimStore` is used.

## Limits

- **`x402.Client` cannot pay a Nano price.** It parses `maxAmountRequired` as `int64`, which tops out near 9.2 × 10^-12 XNO. It stops before calling its `Payer`, as a test pins, so use `nano.Client`.
- **Share one claim store per receiving account.** Two servers with separate stores would each accept the same block. `FileClaimStore` takes an exclusive lock, so one process owns the file.
- **Paying changes the sender's representative** until its next block. Pay from a dedicated spending account and re-set the representative if you care.
- Sends are final. There is no refund path in x402; refund by sending XNO back.

## Tests

```
go test -race ./...
```

The tests cover:

- the stock `x402.Middleware` with `RequireSettlement`, paid by `nano.Client` at 10^27 raw (past `int64`);
- a replay on the same path, on another path and after a restart;
- `Settle` with a changed network, scheme, recipient or amount, which is refused without consuming the payment;
- each block refusal, a node failure, the budget and `PaidError`/`Resend`;
- the stock client never calling its `Payer`.

An opt-in test (`NANO_LIVE_RPC=...`, see `live_test.go`) reads a real send block from a node and checks the response shape.
