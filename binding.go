package nano

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
)

// Identifiers this package uses in x402 requirements and payloads.
const (
	// Binding names how a payment commits to its order. Advertise it in
	// x402.Config.Extra as {"binding": Binding}.
	Binding = "xno-binding/v1/rep"
	Network = "nano:mainnet"
	Scheme  = "exact"
	Asset   = "XNO"
)

var orderIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ErrInvalidOrderID is returned for an order id that is not 32 lowercase hex
// characters (128 random bits).
var ErrInvalidOrderID = errors.New("nano: invalid order id")

// NewOrderID returns a random 128-bit order id as lowercase hex. The payer
// makes it, and it is the payer's claim secret: only its hash (inside the
// representative commitment) is published on the ledger, so nobody who sees
// the block can claim the payment before the payer does.
func NewOrderID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// ValidOrderID reports whether id has the shape NewOrderID produces.
func ValidOrderID(id string) bool { return orderIDPattern.MatchString(id) }

// Commitment binds one order to one destination and one price:
// SHA-256("xno-binding/v1/rep|" + orderID + "|" + payTo + "|" + priceRaw).
func Commitment(orderID, payTo, priceRaw string) [32]byte {
	return sha256.Sum256([]byte("xno-binding/v1/rep|" + orderID + "|" + payTo + "|" + priceRaw))
}

// CommitmentAccount is the Commitment encoded as a nano_ account. The payer
// sets it as the representative of the send block, so the signed block
// itself names the order it pays for.
func CommitmentAccount(orderID, payTo, priceRaw string) string {
	if c := canonicalAccount(payTo); c != "" {
		payTo = c // xrb_ and nano_ spellings of one account commit alike
	}
	c := Commitment(orderID, payTo, priceRaw)
	acct, _ := EncodeAccount(c[:]) // 32 bytes, cannot fail
	return acct
}

// canonicalAccount returns account in its nano_ form, or "" if it is invalid.
func canonicalAccount(account string) string {
	pub, err := DecodeAccount(account)
	if err != nil {
		return ""
	}
	acct, _ := EncodeAccount(pub)
	return acct
}
