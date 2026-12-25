package qkd

import "sync/atomic"

// Telemetry counts hybrid QKD use and the two fail-safe fallback reasons.
type Telemetry struct {
	QKDHybridUsed        atomic.Uint64
	PQCFallbackExhausted atomic.Uint64
	PQCFallbackError     atomic.Uint64
}

// Snapshot is a point-in-time copy of Telemetry.
type Snapshot struct {
	QKDHybridUsed        uint64 `json:"qkd_hybrid_used"`
	PQCFallbackExhausted uint64 `json:"pqc_fallback_exhausted"`
	PQCFallbackError     uint64 `json:"pqc_fallback_error"`
}

func (t *Telemetry) Snapshot() Snapshot {
	if t == nil {
		return Snapshot{}
	}
	return Snapshot{
		QKDHybridUsed:        t.QKDHybridUsed.Load(),
		PQCFallbackExhausted: t.PQCFallbackExhausted.Load(),
		PQCFallbackError:     t.PQCFallbackError.Load(),
	}
}
