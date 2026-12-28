package nano

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go-micro.dev/v6/wrapper/x402"
)

// Vectors from RFC 7693 and the xno-call-binding standard (BINDING-STANDARD.md).
const (
	burnAccount   = "nano_1111111111111111111111111111111111111111111111111111hifc8npp"
	vectorPrice   = "50000000000000000000000000000"
	vectorCommit  = "86e75a339b908cc926a478c1a0e5eb5dd6fc612c1d3251eb661faa78135c36cf"
	vectorRepAcct = "nano_33q9dassq66es6mcay83n5kypqgpzjikr9bkc9ope9xch1borfphgehj4ozj"
)

func TestChecksumIsBlake2b5(t *testing.T) {
	// RFC 7693 BLAKE2b with a 5-byte digest of the empty input.
	if got := hex.EncodeToString(checksum(nil)); got != "7d64c5272e" {
		t.Fatalf("checksum(nil) = %s", got)
	}
}

func TestAccountEncodeDecode(t *testing.T) {
	got, err := EncodeAccount(make([]byte, 32))
	if err != nil || got != burnAccount {
		t.Fatalf("EncodeAccount(zero) = %q, %v", got, err)
	}
	pub := bytes.Repeat([]byte{0xab}, 32)
	acct, _ := EncodeAccount(pub)
	back, err := DecodeAccount(acct)
	if err != nil || !bytes.Equal(back, pub) {
		t.Fatalf("round trip failed: %v", err)
	}
	if _, err := DecodeAccount("xrb_" + acct[5:]); err != nil {
		t.Fatalf("legacy prefix refused: %v", err)
	}
}

func TestAccountRejectsBadChecksumAndShape(t *testing.T) {
	bad := []string{
		burnAccount[:len(burnAccount)-1] + "q",    // checksum changed
		"nano_3" + burnAccount[6:],                // key changed, checksum kept
		"nano_" + strings.Repeat("1", 59),         // too short
		"btc_" + burnAccount[5:],                  // wrong prefix
		strings.Replace(burnAccount, "1", "0", 3), // 0 is not in the alphabet
		"nano_4" + burnAccount[6:],                // pad bits set
	}
	for _, a := range bad {
		if ValidateAccount(a) == nil {
			t.Errorf("ValidateAccount(%q) accepted", a)
		}
	}
}

func TestRawFromXNO(t *testing.T) {
	good := map[string]string{
		"1":                                "1000000000000000000000000000000",
		"0.05":                             vectorPrice,
		"0.001":                            "1000000000000000000000000000",
		".5":                               "500000000000000000000000000000",
		"0.000000000000000000000000000001": "1",
	}
	for in, want := range good {
		got, err := RawFromXNO(in)
		if err != nil || got.String() != want {
			t.Errorf("RawFromXNO(%q) = %v, %v; want %s", in, got, err, want)
		}
	}
	for _, in := range []string{"", "0", "0.0", "-1", "1e3", "1.", "abc", "1,5", "0.0000000000000000000000000000001"} {
		if _, err := RawFromXNO(in); err == nil {
			t.Errorf("RawFromXNO(%q) accepted", in)
		}
	}
}

func TestCommitmentVectors(t *testing.T) {
	c := Commitment("order-0001", burnAccount, vectorPrice)
	if hex.EncodeToString(c[:]) != vectorCommit {
		t.Fatalf("commitment = %x", c)
	}
	if got := CommitmentAccount("order-0001", burnAccount, vectorPrice); got != vectorRepAcct {
		t.Fatalf("commitment account = %s", got)
	}
}

func TestNewOrderID(t *testing.T) {
	a, err := NewOrderID()
	if err != nil || !ValidOrderID(a) {
		t.Fatalf("NewOrderID = %q, %v", a, err)
	}
	b, _ := NewOrderID()
	if a == b {
		t.Fatal("two order ids are equal")
	}
}

const (
	hashA = "A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F90"
	hashB = "0F1E2D3C4B5A69788796A5B4C3D2E1F00F1E2D3C4B5A69788796A5B4C3D2E1F0"
)

func TestFileClaimStoreSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "claims")
	order1, _ := NewOrderID()
	order2, _ := NewOrderID()

	s, err := OpenFileClaimStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Claim(strings.ToLower(hashA), order1); err != nil {
		t.Fatal(err)
	}
	if err := s.Claim(hashA, order2); !errors.Is(err, ErrAlreadyClaimed) {
		t.Fatalf("same block, other order: %v", err)
	}
	if err := s.Claim(hashB, order1); !errors.Is(err, ErrAlreadyClaimed) {
		t.Fatalf("same order, other block: %v", err)
	}
	s.Close()

	s2, err := OpenFileClaimStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if err := s2.Claim(hashA, order2); !errors.Is(err, ErrAlreadyClaimed) {
		t.Fatalf("block replayed after restart: %v", err)
	}
	if err := s2.Claim(hashB, order2); err != nil {
		t.Fatalf("fresh claim after restart: %v", err)
	}
}

func TestFileClaimStoreRefusesMalformedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "claims")
	if err := os.WriteFile(path, []byte("not a claim\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileClaimStore(path); err == nil {
		t.Fatal("malformed claims file accepted")
	}

	// A bad record in the middle is corruption, even when a good one follows.
	order, _ := NewOrderID()
	middle := hashA + " " + order[:10] + "\n" + hashB + " " + order + "\n"
	if err := os.WriteFile(path, []byte(middle), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileClaimStore(path); err == nil {
		t.Fatal("claims file corrupt in the middle accepted")
	}
}

func TestFileClaimStoreDropsIncompleteLastRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "claims")
	order1, _ := NewOrderID()
	order2, _ := NewOrderID()
	// A complete claim, then an append cut off by a crash or a short write.
	torn := hashA + " " + order1 + "\n" + hashB + " " + order2[:7]
	if err := os.WriteFile(path, []byte(torn), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenFileClaimStore(path)
	if err != nil {
		t.Fatalf("torn tail refused: %v", err)
	}
	if err := s.Claim(hashA, order2); !errors.Is(err, ErrAlreadyClaimed) {
		t.Fatalf("complete claim lost: %v", err)
	}
	// The torn claim was never reported as recorded, so it is claimable, and
	// its record must start on its own line.
	if err := s.Claim(hashB, order2); err != nil {
		t.Fatalf("claim after torn tail: %v", err)
	}
	s.Close()

	want := hashA + " " + order1 + "\n" + hashB + " " + order2 + "\n"
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("claims file = %q, want %q", got, want)
	}
	s2, err := OpenFileClaimStore(path)
	if err != nil {
		t.Fatalf("reopen after repair: %v", err)
	}
	s2.Close()
}

func TestFileClaimStoreIsSingleInstance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "claims")
	s, err := OpenFileClaimStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if s2, err := OpenFileClaimStore(path); !errors.Is(err, ErrClaimsLocked) {
		if s2 != nil {
			s2.Close()
		}
		t.Fatalf("second store on the same file: %v", err)
	}
	s.Close()
	s3, err := OpenFileClaimStore(path)
	if err != nil {
		t.Fatalf("reopen after close: %v", err)
	}
	s3.Close()
}

func TestFileClaimStoreFsyncFailureKeepsClaim(t *testing.T) {
	path := filepath.Join(t.TempDir(), "claims")
	order1, _ := NewOrderID()
	order2, _ := NewOrderID()
	s, err := OpenFileClaimStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.sync = func() error { return errors.New("injected fsync failure") }
	if err := s.Claim(hashA, order1); err == nil {
		t.Fatal("fsync failure not reported")
	}
	// The record may be on disk, so the block and order stay spent.
	if err := s.Claim(hashA, order2); !errors.Is(err, ErrAlreadyClaimed) {
		t.Fatalf("block reusable after failed fsync: %v", err)
	}
	if err := s.Claim(hashB, order1); !errors.Is(err, ErrAlreadyClaimed) {
		t.Fatalf("order reusable after failed fsync: %v", err)
	}
	// And the store fails closed until it is reopened.
	if err := s.Claim(hashB, order2); err == nil {
		t.Fatal("claim accepted after failed fsync")
	}
}

// fakeNode answers block_info for the blocks it holds.
type fakeNode map[string]map[string]any

func (n fakeNode) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req map[string]string
	_ = json.NewDecoder(r.Body).Decode(&req)
	b, ok := n[req["hash"]]
	if req["action"] != "block_info" || !ok {
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "Block not found"})
		return
	}
	_ = json.NewEncoder(w).Encode(b)
}

func sendBlock(payer, payTo, amount, rep string, ts time.Time) map[string]any {
	return map[string]any{
		"block_account":   payer,
		"amount":          amount,
		"confirmed":       "true",
		"subtype":         "send",
		"local_timestamp": strconv.FormatInt(ts.Unix(), 10),
		"contents": map[string]string{
			"type":            "state",
			"representative":  rep,
			"link_as_account": payTo,
		},
	}
}

// fixture: a fake node behind httptest, a facilitator and a paywall served by
// the real x402.Middleware with settlement required.
type fixture struct {
	t      *testing.T
	node   fakeNode
	fac    *Facilitator
	payTo  string
	payer  string
	price  string
	now    time.Time
	path   string
	claims *FileClaimStore
	srv    *httptest.Server
	hits   atomic.Int32
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, node: fakeNode{}}
	f.payTo, _ = EncodeAccount(bytes.Repeat([]byte{0x22}, 32))
	f.payer, _ = EncodeAccount(bytes.Repeat([]byte{0x11}, 32))
	price, _ := RawFromXNO("0.001") // 10^27 raw, past int64
	f.price = price.String()
	nodeSrv := httptest.NewServer(f.node)
	t.Cleanup(nodeSrv.Close)
	f.path = filepath.Join(t.TempDir(), "claims")
	var err error
	f.claims, err = OpenFileClaimStore(f.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.claims.Close() })
	f.fac, err = NewFacilitator(nodeSrv.URL, f.payTo, f.claims)
	if err != nil {
		t.Fatal(err)
	}
	f.now = time.Unix(1_800_000_000, 0)
	f.fac.Verifier().Now = func() time.Time { return f.now }
	cfg := Config(f.payTo, f.fac)
	cfg.Amount = f.price
	mux := http.NewServeMux()
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		io.WriteString(w, "served "+r.URL.Path)
	})
	mux.Handle("/", x402.Middleware(cfg)(ok))
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// send plays the wallet: it records a confirmed send block on the fake node.
func (f *fixture) send(hash string) Sender {
	return func(_ context.Context, payTo string, amount *big.Int, rep string) (string, error) {
		f.node[hash] = sendBlock(f.payer, payTo, amount.String(), rep, f.now.Add(-time.Minute))
		return hash, nil
	}
}

func (f *fixture) requirements() x402.Requirements {
	cfg := Config(f.payTo, f.fac)
	return x402.Requirements{Scheme: Scheme, Network: cfg.Network, MaxAmountRequired: f.price, PayTo: f.payTo, Asset: Asset, Extra: cfg.Extra}
}

func get(t *testing.T, c *Client, url string) (*http.Response, error) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	return c.Do(req)
}

func TestClientPaysRealMiddlewareOnceWithAmountPastInt64(t *testing.T) {
	f := newFixture(t)
	if _, err := strconv.ParseInt(f.price, 10, 64); err == nil {
		t.Fatal("fixture price must not fit int64")
	}
	c := &Client{Payer: Payer{Send: f.send(hashA)}}
	resp, err := get(t, c, f.srv.URL+"/report")
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "served /report" {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	if got := resp.Header.Get(x402.PaymentResponseHeader); got != hashA {
		t.Fatalf("settlement header = %q", got)
	}
	if c.Spent().String() != f.price {
		t.Fatalf("spent = %s", c.Spent())
	}
	if !f.claims.Claimed(hashA) {
		t.Fatal("block not claimed after settlement")
	}
}

func TestReplayIsRefusedOnAnyPathAndAfterRestart(t *testing.T) {
	f := newFixture(t)
	var payment string
	pay := Payer{Send: f.send(hashA)}
	payment, err := pay.Pay(context.Background(), f.requirements())
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{}
	for i, path := range []string{"/a", "/a", "/b"} {
		req, _ := http.NewRequest(http.MethodGet, f.srv.URL+path, nil)
		resp, err := c.Resend(req, payment)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		want := 402
		if i == 0 {
			want = 200
		}
		if resp.StatusCode != want {
			t.Fatalf("use %d on %s: status %d, want %d", i, path, resp.StatusCode, want)
		}
	}
	if f.hits.Load() != 1 {
		t.Fatalf("handler ran %d times", f.hits.Load())
	}
	// Restart: a new store over the same file still refuses the block.
	f.claims.Close()
	claims, err := OpenFileClaimStore(f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer claims.Close()
	if !claims.Claimed(hashA) {
		t.Fatal("claim lost on restart")
	}
}

// Regression for review on micro/go-micro#5065: Settle must check the
// requirements it is given, and a mismatch must not consume the payment.
func TestSettleRefusesMismatchedRequirementsWithoutConsuming(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	req := f.requirements()
	payment, err := Payer{Send: f.send(hashA)}.Pay(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := f.fac.Verify(ctx, payment, req); err != nil || !res.Valid {
		t.Fatalf("Verify = %+v, %v", res, err)
	}
	if f.claims.Claimed(hashA) {
		t.Fatal("Verify consumed the payment")
	}
	other, _ := EncodeAccount(bytes.Repeat([]byte{0x33}, 32))
	bigger := new(big.Int)
	bigger.SetString(f.price, 10)
	bigger.Add(bigger, big.NewInt(1))
	mismatches := map[string]func(r *x402.Requirements){
		"network":   func(r *x402.Requirements) { r.Network = "base" },
		"scheme":    func(r *x402.Requirements) { r.Scheme = "upto" },
		"recipient": func(r *x402.Requirements) { r.PayTo = other },
		"amount":    func(r *x402.Requirements) { r.MaxAmountRequired = bigger.String() },
	}
	for name, change := range mismatches {
		bad := req
		change(&bad)
		res, err := f.fac.Settle(ctx, payment, bad)
		if err != nil || res.Valid {
			t.Errorf("Settle with different %s = %+v, %v", name, res, err)
		}
		if f.claims.Claimed(hashA) {
			t.Fatalf("Settle with different %s consumed the payment", name)
		}
	}
	res, err := f.fac.Settle(ctx, payment, req)
	if err != nil || !res.Valid || res.Settlement != hashA || res.Payer != f.payer {
		t.Fatalf("Settle = %+v, %v", res, err)
	}
	if res, _ := f.fac.Settle(ctx, payment, req); res.Valid {
		t.Fatal("second Settle accepted")
	}
	if res, _ := f.fac.Verify(ctx, payment, req); res.Valid {
		t.Fatal("Verify accepts a settled payment")
	}
}

func TestPaymentRefusals(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	req := f.requirements()
	order, _ := NewOrderID()
	other, _ := NewOrderID()
	rep := CommitmentAccount(order, f.payTo, f.price)
	recent := f.now.Add(-time.Minute)
	otherPayTo, _ := EncodeAccount(bytes.Repeat([]byte{0x33}, 32))
	p, _ := new(big.Int).SetString(f.price, 10)
	over := new(big.Int).Add(p, big.NewInt(1)).String()
	short := new(big.Int).Sub(p, big.NewInt(1)).String()
	unconfirmed := sendBlock(f.payer, f.payTo, f.price, rep, recent)
	unconfirmed["confirmed"] = "false"
	receive := sendBlock(f.payer, f.payTo, f.price, rep, recent)
	receive["subtype"] = "receive"
	cases := []struct {
		name  string
		block map[string]any
		order string
	}{
		{"wrong destination", sendBlock(f.payer, otherPayTo, f.price, rep, recent), order},
		{"overpaid", sendBlock(f.payer, f.payTo, over, rep, recent), order},
		{"underpaid", sendBlock(f.payer, f.payTo, short, rep, recent), order},
		{"someone else's block", sendBlock(f.payer, f.payTo, f.price, rep, recent), other},
		{"plain representative", sendBlock(f.payer, f.payTo, f.price, f.payer, recent), order},
		{"unconfirmed", unconfirmed, order},
		{"not a send", receive, order},
		{"too old", sendBlock(f.payer, f.payTo, f.price, rep, f.now.Add(-time.Hour)), order},
	}
	for _, c := range cases {
		f.node[hashA] = c.block
		res, err := f.fac.Settle(ctx, EncodePayment(c.order, hashA), req)
		if err != nil || res.Valid {
			t.Errorf("%s: %+v, %v", c.name, res, err)
		}
	}
	for name, payment := range map[string]string{
		"unknown block": EncodePayment(order, hashB),
		"bad order id":  EncodePayment("not-an-order", hashA),
		"bad hash":      EncodePayment(order, "xyz"),
		"not base64":    "%%%",
		"other network": base64.StdEncoding.EncodeToString([]byte(`{"scheme":"exact","network":"base","payload":{}}`)),
	} {
		if res, err := f.fac.Settle(ctx, payment, req); err != nil || res.Valid {
			t.Errorf("%s: %+v, %v", name, res, err)
		}
	}
	// None of the refusals consumed the order: the right block still pays.
	f.node[hashA] = sendBlock(f.payer, f.payTo, f.price, rep, recent)
	if res, err := f.fac.Settle(ctx, EncodePayment(order, strings.ToLower(hashA)), req); err != nil || !res.Valid {
		t.Fatalf("valid payment after refusals: %+v, %v", res, err)
	}
}

func TestNodeFailureIsAnErrorNotARefusal(t *testing.T) {
	f := newFixture(t)
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusBadGateway)
	}))
	defer down.Close()
	f.fac.Verifier().RPCURL = down.URL
	order, _ := NewOrderID()
	if _, err := f.fac.Settle(context.Background(), EncodePayment(order, hashA), f.requirements()); err == nil {
		t.Fatal("node failure reported as a plain refusal")
	}
}

func TestClientBudgetAndPaidError(t *testing.T) {
	f := newFixture(t)
	p, _ := new(big.Int).SetString(f.price, 10)
	tight := &Client{Payer: Payer{Send: f.send(hashA)}, Budget: new(big.Int).Sub(p, big.NewInt(1))}
	if _, err := get(t, tight, f.srv.URL+"/x"); err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatalf("over-budget payment: %v", err)
	}
	if tight.Spent().Sign() != 0 {
		t.Fatal("refused payment was counted")
	}

	// A sender that "sends" a block the node does not confirm: the server
	// answers 402 to the payment, the money is counted as spent, and the
	// error carries the payment for a retry.
	ghost := func(context.Context, string, *big.Int, string) (string, error) { return hashB, nil }
	c := &Client{Payer: Payer{Send: ghost}}
	_, err := get(t, c, f.srv.URL+"/x")
	var pe *PaidError
	if !errors.As(err, &pe) || pe.Payment == "" {
		t.Fatalf("want PaidError, got %v", err)
	}
	if c.Spent().String() != f.price {
		t.Fatalf("spent after paid failure = %s", c.Spent())
	}
	// Once the block confirms, Resend with the same payment is served.
	var dec PaymentPayload
	raw, _ := base64.StdEncoding.DecodeString(pe.Payment)
	_ = json.Unmarshal(raw, &dec)
	f.node[hashB] = sendBlock(f.payer, f.payTo, f.price, CommitmentAccount(dec.Payload.OrderID, f.payTo, f.price), f.now)
	req, _ := http.NewRequest(http.MethodGet, f.srv.URL+"/x", nil)
	resp, err := c.Resend(req, pe.Payment)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("Resend: %v %v", resp, err)
	}
	resp.Body.Close()
}

// The stock x402.Client keeps amounts in int64, so it cannot take a Nano
// price; it must stop before paying. Use Client from this package.
func TestStockClientNeverPaysANanoPrice(t *testing.T) {
	f := newFixture(t)
	var called atomic.Bool
	stock := &x402.Client{Payer: payerFunc(func(context.Context, x402.Requirements) (string, error) {
		called.Store(true)
		return "", errors.New("unexpected")
	})}
	req, _ := http.NewRequest(http.MethodGet, f.srv.URL+"/x", nil)
	resp, err := stock.Do(req)
	if err == nil && resp != nil && resp.StatusCode == 200 {
		t.Skip("x402.Client now handles amounts past int64")
	}
	if called.Load() {
		t.Fatal("stock client invoked the Payer")
	}
}

type payerFunc func(context.Context, x402.Requirements) (string, error)

func (p payerFunc) Pay(ctx context.Context, r x402.Requirements) (string, error) { return p(ctx, r) }

func TestChallengeAdvertisesNano(t *testing.T) {
	f := newFixture(t)
	resp, err := http.Get(f.srv.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var ch struct {
		Accepts []x402.Requirements `json:"accepts"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&ch)
	if resp.StatusCode != 402 || len(ch.Accepts) != 1 {
		t.Fatalf("status %d accepts %+v", resp.StatusCode, ch.Accepts)
	}
	r := ch.Accepts[0]
	if r.Network != Network || r.Scheme != Scheme || r.Asset != Asset || r.PayTo != f.payTo || r.MaxAmountRequired != f.price || r.Extra["binding"] != Binding {
		t.Fatalf("requirements = %+v", r)
	}
}

func TestPayerRefusesOtherNetworksAndXrbPayToCommitsAlike(t *testing.T) {
	f := newFixture(t)
	req := f.requirements()
	req.Network = "base"
	if _, err := (Payer{Send: f.send(hashA)}).Pay(context.Background(), req); err == nil {
		t.Fatal("paid a base requirement")
	}
	if CommitmentAccount("o", "xrb_"+f.payTo[5:], f.price) != CommitmentAccount("o", f.payTo, f.price) {
		t.Fatal("xrb_ spelling commits differently")
	}
}

func TestNewFacilitatorConfiguration(t *testing.T) {
	payTo, _ := EncodeAccount(bytes.Repeat([]byte{0x22}, 32))
	claims := NewMemoryClaimStore()
	for _, u := range []string{"http://node.example:7076", "https://user:pw@node.example/rpc", "ftp://node.example"} {
		if _, err := NewFacilitator(u, payTo, claims); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
	for _, u := range []string{"https://node.example/rpc", "http://127.0.0.1:7076", "http://localhost:7076", "http://10.0.0.5:7076"} {
		if _, err := NewFacilitator(u, payTo, claims); err != nil {
			t.Errorf("%s refused: %v", u, err)
		}
	}
	if _, err := NewFacilitator("https://node.example", payTo[:len(payTo)-1]+"1", claims); err == nil {
		t.Error("bad pay-to checksum accepted")
	}
	if _, err := NewFacilitator("https://node.example", payTo, nil); err == nil {
		t.Error("missing claim store accepted")
	}
}

func TestMemoryClaimStore(t *testing.T) {
	s := NewMemoryClaimStore()
	o1, _ := NewOrderID()
	o2, _ := NewOrderID()
	if err := s.Claim(strings.ToLower(hashA), o1); err != nil || !s.Claimed(hashA) {
		t.Fatalf("claim: %v", err)
	}
	if err := s.Claim(hashA, o2); !errors.Is(err, ErrAlreadyClaimed) {
		t.Fatalf("block reuse: %v", err)
	}
	if err := s.Claim(hashB, o1); !errors.Is(err, ErrAlreadyClaimed) {
		t.Fatalf("order reuse: %v", err)
	}
}
