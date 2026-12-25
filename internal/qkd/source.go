package qkd

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// ErrExhausted means the KMS had no keys left to deliver.
var ErrExhausted = errors.New("qkd key pool exhausted")

// Material is one decoded QKD key ready for HKDF.
type Material struct {
	KeyID string
	Key   []byte
}

// Source fetches ETSI 014 keys, optionally in batches, and caches unused keys
// on the SAE side. It is safe for concurrent use.
type Source struct {
	Client    *Client
	SlaveSAE  string
	MasterSAE string
	Batch     int
	SizeBits  int

	// Cooldown is how long Take answers with the last KMS error instead of
	// calling again. Without it, every payment during an outage waits for the
	// full client timeout, one after the other.
	Cooldown time.Duration

	mu        sync.Mutex
	cache     []Material
	downUntil time.Time
	downErr   error
}

// NewSource builds a key source. Batch defaults to 8.
func NewSource(client *Client, slaveSAE, masterSAE string, batch int) *Source {
	if batch <= 0 {
		batch = 8
	}
	return &Source{
		Client:    client,
		SlaveSAE:  slaveSAE,
		MasterSAE: masterSAE,
		Batch:     batch,
		SizeBits:  defaultKeySizeBits,
		Cooldown:  time.Second,
	}
}

// Take returns one unused QKD key, refilling the local cache when needed.
func (s *Source) Take(ctx context.Context) (*Material, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cache) == 0 {
		if time.Now().Before(s.downUntil) {
			return nil, s.downErr
		}
		if err := s.refillLocked(ctx); err != nil {
			if !isExhausted(err) && ctx.Err() == nil {
				s.downUntil, s.downErr = time.Now().Add(s.Cooldown), err
			}
			return nil, err
		}
	}
	if len(s.cache) == 0 {
		return nil, ErrExhausted
	}
	m := s.cache[0]
	s.cache = s.cache[1:]
	return &m, nil
}

func (s *Source) refillLocked(ctx context.Context) error {
	n := s.Batch
	kc, err := s.Client.EncKeys(ctx, s.SlaveSAE, n, s.SizeBits)
	if err != nil {
		if isExhausted(err) {
			// A smaller request may still succeed when the pool is nearly empty.
			if n > 1 {
				kc, err = s.Client.EncKeys(ctx, s.SlaveSAE, 1, s.SizeBits)
			}
		}
		if err != nil {
			if isExhausted(err) {
				return ErrExhausted
			}
			return err
		}
	}
	for _, k := range kc.Keys {
		raw, err := base64.StdEncoding.DecodeString(k.Key)
		if err != nil {
			return fmt.Errorf("qkd key decode: %w", err)
		}
		s.cache = append(s.cache, Material{KeyID: k.KeyID, Key: raw})
	}
	return nil
}

// Fetch retrieves previously issued keys by ID from the slave SAE's KME.
func (s *Source) Fetch(ctx context.Context, keyID string) (*Material, error) {
	kc, err := s.Client.DecKeys(ctx, s.MasterSAE, []string{keyID})
	if err != nil {
		return nil, err
	}
	if len(kc.Keys) != 1 {
		return nil, fmt.Errorf("qkd dec_keys returned %d keys", len(kc.Keys))
	}
	raw, err := base64.StdEncoding.DecodeString(kc.Keys[0].Key)
	if err != nil {
		return nil, fmt.Errorf("qkd key decode: %w", err)
	}
	return &Material{KeyID: kc.Keys[0].KeyID, Key: raw}, nil
}

func isExhausted(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrExhausted) {
		return true
	}
	var api *APIError
	if errors.As(err, &api) {
		return api.Status == 503 || api.Status == 400 && containsInsufficient(api.Message)
	}
	return false
}

func containsInsufficient(msg string) bool {
	return len(msg) > 0 && (msg == "insufficient keys in pool" || msg == "qkd key pool exhausted")
}

// ClassifyFallback reports whether err is pool exhaustion or a transport/KMS error.
func ClassifyFallback(err error) (exhausted bool) {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrExhausted) || isExhausted(err) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return false
	}
	return false
}
