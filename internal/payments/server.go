package payments

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/narditech/pqc-instant-payments-lab/internal/qkd"
)

// Server exposes the settlement processor over HTTP.
type Server struct {
	Processor *Processor
	Telemetry *qkd.Telemetry
}

// Handler returns the lab HTTP mux.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.health)
	mux.HandleFunc("/metrics", s.metrics)
	mux.HandleFunc("/v1/payments", s.pay)
	return mux
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) metrics(w http.ResponseWriter, _ *http.Request) {
	snap := qkd.Snapshot{}
	if s.Telemetry != nil {
		snap = s.Telemetry.Snapshot()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"settled":                s.Processor.SettledCount(),
		"qkd_hybrid_used":        snap.QKDHybridUsed,
		"pqc_fallback_exhausted": snap.PQCFallbackExhausted,
		"pqc_fallback_error":     snap.PQCFallbackError,
		"pqc_resealed":           snap.PQCResealed,
	})
}

func (s *Server) pay(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "read body"})
		return
	}
	env, err := DecodeEnvelope(raw)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	st, err := s.Processor.Process(r.Context(), env)
	if err != nil {
		code := http.StatusUnprocessableEntity
		if err.Error() == "idempotency_key_conflict" {
			code = http.StatusConflict
		}
		if errors.Is(err, ErrQKDKeyUnavailable) {
			code = http.StatusServiceUnavailable
		}
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}
	status := http.StatusCreated
	if st.Replayed {
		status = http.StatusOK
	}
	writeJSON(w, status, st)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
