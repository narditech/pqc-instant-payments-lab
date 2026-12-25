package payments

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode"
)

const (
	maxIDLen     = 64
	minIDLen     = 8
	replayWindow = 5 * time.Minute
	futureSkew   = 30 * time.Second
)

// Instruction is an ISO-20022 / Pix-inspired instant payment instruction.
// Amounts are integer minor units (centavos, euro cents). Never a float.
type Instruction struct {
	EndToEndID     string    `json:"end_to_end_id"`
	IdempotencyKey string    `json:"idempotency_key"`
	AmountMinor    int64     `json:"amount_minor"`
	Currency       string    `json:"currency"`
	DebtorKey      string    `json:"debtor_key"`
	CreditorKey    string    `json:"creditor_key"`
	Timestamp      time.Time `json:"timestamp"`
}

// Validate checks required fields, currency, amount, and the replay window.
func (in Instruction) Validate(now time.Time) error {
	if err := checkID("end_to_end_id", in.EndToEndID); err != nil {
		return err
	}
	if err := checkID("idempotency_key", in.IdempotencyKey); err != nil {
		return err
	}
	if in.AmountMinor <= 0 {
		return fmt.Errorf("amount_minor must be a positive integer")
	}
	if err := checkCurrency(in.Currency); err != nil {
		return err
	}
	if err := checkID("debtor_key", in.DebtorKey); err != nil {
		return err
	}
	if err := checkID("creditor_key", in.CreditorKey); err != nil {
		return err
	}
	if in.DebtorKey == in.CreditorKey {
		return fmt.Errorf("debtor_key and creditor_key must differ")
	}
	if in.Timestamp.IsZero() {
		return fmt.Errorf("timestamp is required")
	}
	ts := in.Timestamp.UTC()
	now = now.UTC()
	if ts.After(now.Add(futureSkew)) {
		return fmt.Errorf("timestamp is too far in the future")
	}
	if now.Sub(ts) > replayWindow {
		return fmt.Errorf("timestamp is outside the replay window")
	}
	return nil
}

func checkID(field, v string) error {
	if len(v) < minIDLen || len(v) > maxIDLen {
		return fmt.Errorf("%s length must be %d..%d", field, minIDLen, maxIDLen)
	}
	for _, r := range v {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' {
			continue
		}
		return fmt.Errorf("%s contains invalid character", field)
	}
	return nil
}

func checkCurrency(c string) error {
	if len(c) != 3 {
		return fmt.Errorf("currency must be a 3-letter ISO 4217 code")
	}
	for _, r := range c {
		if r < 'A' || r > 'Z' {
			return fmt.Errorf("currency must be uppercase A-Z")
		}
	}
	return nil
}

// CanonicalJSON returns a stable encoding used for fingerprints.
func (in Instruction) CanonicalJSON() ([]byte, error) {
	type wire struct {
		EndToEndID     string `json:"end_to_end_id"`
		IdempotencyKey string `json:"idempotency_key"`
		AmountMinor    int64  `json:"amount_minor"`
		Currency       string `json:"currency"`
		DebtorKey      string `json:"debtor_key"`
		CreditorKey    string `json:"creditor_key"`
		Timestamp      string `json:"timestamp"`
	}
	return json.Marshal(wire{
		EndToEndID:     in.EndToEndID,
		IdempotencyKey: in.IdempotencyKey,
		AmountMinor:    in.AmountMinor,
		Currency:       in.Currency,
		DebtorKey:      in.DebtorKey,
		CreditorKey:    in.CreditorKey,
		Timestamp:      in.Timestamp.UTC().Format(time.RFC3339Nano),
	})
}

// Fingerprint is SHA-256 of the canonical instruction.
func (in Instruction) Fingerprint() (string, error) {
	b, err := in.CanonicalJSON()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// ParseInstruction decodes and does not validate.
func ParseInstruction(raw []byte) (Instruction, error) {
	var in Instruction
	if err := json.Unmarshal(raw, &in); err != nil {
		return Instruction{}, fmt.Errorf("instruction json: %w", err)
	}
	in.Currency = strings.ToUpper(in.Currency)
	return in, nil
}
