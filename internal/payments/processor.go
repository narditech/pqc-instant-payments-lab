package payments

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/narditech/pqc-instant-payments-lab/internal/crypto"
	"github.com/narditech/pqc-instant-payments-lab/internal/qkd"
)

const (
	PathClassical         = "classical"
	PathPQC               = "pqc"
	PathQKDHybrid         = "qkd_hybrid"
	PathFallbackExhausted = "pqc_fallback_exhausted"
	PathFallbackError     = "pqc_fallback_error"
)

// ErrClassicalRefused rejects an envelope protected only by classical
// cryptography. Without it, forging one Ed25519 signature would be enough to
// spend, and the post-quantum half of the lab would protect nothing.
var ErrClassicalRefused = errors.New("classical envelope refused")

// Settlement is the processor's record of one accepted instruction.
type Settlement struct {
	PaymentID      string      `json:"payment_id"`
	EndToEndID     string      `json:"end_to_end_id"`
	IdempotencyKey string      `json:"idempotency_key"`
	AmountMinor    int64       `json:"amount_minor"`
	Currency       string      `json:"currency"`
	DebtorKey      string      `json:"debtor_key"`
	CreditorKey    string      `json:"creditor_key"`
	Mode           crypto.Mode `json:"mode"`
	KeyPath        string      `json:"key_path"`
	Replayed       bool        `json:"replayed"`
	SettledAt      time.Time   `json:"settled_at"`
}

type idemRecord struct {
	fingerprint string
	settlement  Settlement
}

// Processor verifies sealed instructions and settles them exactly once.
type Processor struct {
	Recipient *crypto.Identity
	Directory map[string]*crypto.PublicIdentity
	QKD       *qkd.Source
	Clock     func() time.Time

	// AllowClassical accepts X25519 + Ed25519 envelopes. It is off by default:
	// the sender chooses the suite, so a recipient that takes classical
	// envelopes is only as strong as Ed25519, whatever honest senders use.
	// The lab turns it on to measure the classical baseline.
	AllowClassical bool

	mu          sync.Mutex
	byIdem      map[string]idemRecord
	byE2E       map[string]string
	balances    map[string]int64
	settlements []Settlement
}

// NewProcessor constructs an empty in-memory ledger. Opening balances are optional.
func NewProcessor(recipient *crypto.Identity, directory map[string]*crypto.PublicIdentity, qkdSource *qkd.Source) *Processor {
	return &Processor{
		Recipient: recipient,
		Directory: directory,
		QKD:       qkdSource,
		Clock:     func() time.Time { return time.Now().UTC() },
		byIdem:    make(map[string]idemRecord),
		byE2E:     make(map[string]string),
		balances:  make(map[string]int64),
	}
}

// Credit sets an opening balance in minor units.
func (p *Processor) Credit(account string, minor int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.balances[account] = minor
}

// Balance returns the current minor-unit balance.
func (p *Processor) Balance(account string) int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.balances[account]
}

// SettledCount is the number of unique committed payments.
func (p *Processor) SettledCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.settlements)
}

// Seal builds an envelope for inst using the requested mode.
// Hybrid mode tries QKD first and falls back to pure PQC without dropping the payment.
func Seal(ctx context.Context, mode crypto.Mode, sender *crypto.Identity, recipient *crypto.PublicIdentity, inst Instruction, src *qkd.Source, tel *qkd.Telemetry) (*crypto.Envelope, string, error) {
	plain, err := inst.CanonicalJSON()
	if err != nil {
		return nil, "", err
	}
	switch mode {
	case crypto.ModeClassical:
		env, err := crypto.Seal(mode, sender, recipient, plain, nil)
		return env, PathClassical, err
	case crypto.ModePQC:
		env, err := crypto.Seal(mode, sender, recipient, plain, nil)
		return env, PathPQC, err
	case crypto.ModeHybrid:
		if src == nil {
			env, err := crypto.Seal(crypto.ModePQC, sender, recipient, plain, nil)
			if tel != nil {
				tel.PQCFallbackError.Add(1)
			}
			return env, PathFallbackError, err
		}
		mat, err := src.Take(ctx)
		if err != nil {
			env, sealErr := crypto.Seal(crypto.ModePQC, sender, recipient, plain, nil)
			if qkd.ClassifyFallback(err) {
				if tel != nil {
					tel.PQCFallbackExhausted.Add(1)
				}
				return env, PathFallbackExhausted, sealErr
			}
			if tel != nil {
				tel.PQCFallbackError.Add(1)
			}
			return env, PathFallbackError, sealErr
		}
		env, err := crypto.Seal(crypto.ModeHybrid, sender, recipient, plain, &crypto.QKDMaterial{
			KeyID: mat.KeyID,
			Key:   mat.Key,
		})
		if err != nil {
			return nil, "", err
		}
		if tel != nil {
			tel.QKDHybridUsed.Add(1)
		}
		return env, PathQKDHybrid, nil
	default:
		return nil, "", fmt.Errorf("unknown mode %q", mode)
	}
}

// Process opens the envelope, validates the instruction, and settles it.
func (p *Processor) Process(ctx context.Context, env *crypto.Envelope) (Settlement, error) {
	if env == nil {
		return Settlement{}, fmt.Errorf("envelope is required")
	}
	if env.Mode == crypto.ModeClassical && !p.AllowClassical {
		return Settlement{}, ErrClassicalRefused
	}
	sender, ok := p.Directory[env.SenderID]
	if !ok {
		return Settlement{}, fmt.Errorf("unknown sender %q", env.SenderID)
	}
	var qkdKey []byte
	if env.Mode == crypto.ModeHybrid {
		if p.QKD == nil {
			return Settlement{}, fmt.Errorf("hybrid envelope requires a QKD source")
		}
		mat, err := p.QKD.Fetch(ctx, env.QKDKeyID)
		if err != nil {
			return Settlement{}, fmt.Errorf("qkd dec_keys: %w", err)
		}
		qkdKey = mat.Key
	}
	plain, err := crypto.Open(p.Recipient, sender, env, qkdKey)
	if err != nil {
		return Settlement{}, err
	}
	inst, err := ParseInstruction(plain)
	if err != nil {
		return Settlement{}, err
	}
	now := p.Clock()
	if err := inst.Validate(now); err != nil {
		return Settlement{}, err
	}
	if inst.DebtorKey != env.SenderID {
		return Settlement{}, fmt.Errorf("debtor_key does not match envelope sender")
	}
	if inst.CreditorKey != env.RecipientID {
		return Settlement{}, fmt.Errorf("creditor_key does not match envelope recipient")
	}
	fp, err := inst.Fingerprint()
	if err != nil {
		return Settlement{}, err
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if rec, exists := p.byIdem[inst.IdempotencyKey]; exists {
		if rec.fingerprint != fp {
			return Settlement{}, fmt.Errorf("idempotency_key_conflict")
		}
		out := rec.settlement
		out.Replayed = true
		return out, nil
	}
	if prev, exists := p.byE2E[inst.EndToEndID]; exists {
		return Settlement{}, fmt.Errorf("replayed end_to_end_id already settled as %s", prev)
	}
	if p.balances[inst.DebtorKey] < inst.AmountMinor {
		return Settlement{}, fmt.Errorf("insufficient_funds")
	}

	p.balances[inst.DebtorKey] -= inst.AmountMinor
	p.balances[inst.CreditorKey] += inst.AmountMinor

	path := PathClassical
	switch env.Mode {
	case crypto.ModePQC:
		path = PathPQC
	case crypto.ModeHybrid:
		path = PathQKDHybrid
	}
	st := Settlement{
		PaymentID:      inst.EndToEndID,
		EndToEndID:     inst.EndToEndID,
		IdempotencyKey: inst.IdempotencyKey,
		AmountMinor:    inst.AmountMinor,
		Currency:       inst.Currency,
		DebtorKey:      inst.DebtorKey,
		CreditorKey:    inst.CreditorKey,
		Mode:           env.Mode,
		KeyPath:        path,
		SettledAt:      now,
	}
	p.byIdem[inst.IdempotencyKey] = idemRecord{fingerprint: fp, settlement: st}
	p.byE2E[inst.EndToEndID] = st.PaymentID
	p.settlements = append(p.settlements, st)
	return st, nil
}

// DecodeEnvelope parses a JSON envelope.
func DecodeEnvelope(raw []byte) (*crypto.Envelope, error) {
	var env crypto.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("envelope json: %w", err)
	}
	return &env, nil
}
