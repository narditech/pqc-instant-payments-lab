package payments

import (
	"context"
	"crypto/sha256"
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
	PathResealed          = "pqc_resealed"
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
	byEnvelope  map[[sha256.Size]byte]Settlement
	inFlight    map[[sha256.Size]byte]chan struct{}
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

		byEnvelope: make(map[[sha256.Size]byte]Settlement),
		inFlight:   make(map[[sha256.Size]byte]chan struct{}),
		byE2E:      make(map[string]string),
		balances:   make(map[string]int64),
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

// ErrQKDKeyUnavailable means the envelope is authentic but the recipient could
// not get its QKD key. Nothing was settled, so the sender can seal the same
// instruction again without QKD.
var ErrQKDKeyUnavailable = errors.New("qkd_key_unavailable")

// Submit seals inst, delivers it, and returns the settlement. If the recipient
// cannot get the QKD key, because the KMS failed after sealing, Submit seals the
// same instruction in pure PQC and delivers it once more. The idempotency key is
// the same, so the second delivery cannot pay twice.
func Submit(ctx context.Context, mode crypto.Mode, sender *crypto.Identity, recipient *crypto.PublicIdentity, inst Instruction, src *qkd.Source, tel *qkd.Telemetry, deliver func(context.Context, *crypto.Envelope) (Settlement, error)) (Settlement, *crypto.Envelope, string, error) {
	env, path, err := Seal(ctx, mode, sender, recipient, inst, src, tel)
	if err != nil {
		return Settlement{}, nil, path, err
	}
	st, err := deliver(ctx, env)
	if !errors.Is(err, ErrQKDKeyUnavailable) {
		return st, env, path, err
	}
	if tel != nil {
		tel.PQCResealed.Add(1)
	}
	env, _, err = Seal(ctx, crypto.ModePQC, sender, recipient, inst, nil, nil)
	if err != nil {
		return Settlement{}, nil, PathResealed, err
	}
	st, err = deliver(ctx, env)
	return st, env, PathResealed, err
}

// claim returns the settlement of an envelope that was already processed, or
// reserves it for the caller. Copies that arrive meanwhile wait: the QKD key of
// a hybrid envelope is delivered once, so only one of them can open it.
func (p *Processor) claim(ctx context.Context, digest [sha256.Size]byte) (st Settlement, settled bool, release func(), err error) {
	for {
		p.mu.Lock()
		if st, ok := p.byEnvelope[digest]; ok {
			p.mu.Unlock()
			st.Replayed = true
			return st, true, nil, nil
		}
		busy, ok := p.inFlight[digest]
		if !ok {
			done := make(chan struct{})
			p.inFlight[digest] = done
			p.mu.Unlock()
			return Settlement{}, false, func() {
				p.mu.Lock()
				delete(p.inFlight, digest)
				p.mu.Unlock()
				close(done)
			}, nil
		}
		p.mu.Unlock()
		select {
		case <-busy:
		case <-ctx.Done():
			return Settlement{}, false, nil, ctx.Err()
		}
	}
}

func (p *Processor) fetchKey(ctx context.Context, keyID string) ([]byte, error) {
	if p.QKD == nil {
		return nil, fmt.Errorf("hybrid envelope requires a QKD source")
	}
	mat, err := p.QKD.Fetch(ctx, keyID)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrQKDKeyUnavailable, err)
	}
	return mat.Key, nil
}

// Process opens the envelope, validates the instruction, and settles it. The
// same envelope again returns the first settlement, however late it arrives.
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
	digest := env.Digest()
	prior, settled, release, err := p.claim(ctx, digest)
	if err != nil || settled {
		return prior, err
	}
	defer release()
	plain, err := crypto.OpenWith(p.Recipient, sender, env, func(keyID string) ([]byte, error) {
		return p.fetchKey(ctx, keyID)
	})
	if err != nil {
		return Settlement{}, err
	}
	inst, err := ParseInstruction(plain)
	if err != nil {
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
	// A payment that already settled is answered before the replay window is
	// checked: a client that retries late must learn that the money moved.
	if out, ok := p.settledAs(inst.IdempotencyKey, fp); ok {
		return out, nil
	}
	now := p.Clock()
	if err := inst.Validate(now); err != nil {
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
	p.byEnvelope[digest] = st
	p.settlements = append(p.settlements, st)
	return st, nil
}

func (p *Processor) settledAs(idempotencyKey, fingerprint string) (Settlement, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	rec, ok := p.byIdem[idempotencyKey]
	if !ok || rec.fingerprint != fingerprint {
		return Settlement{}, false
	}
	out := rec.settlement
	out.Replayed = true
	return out, true
}

// DecodeEnvelope parses a JSON envelope.
func DecodeEnvelope(raw []byte) (*crypto.Envelope, error) {
	var env crypto.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("envelope json: %w", err)
	}
	return &env, nil
}
