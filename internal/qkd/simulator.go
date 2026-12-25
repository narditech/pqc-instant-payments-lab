package qkd

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	defaultKeySizeBits = 256
	defaultMaxPerReq   = 128
)

// SimulatorConfig controls the local ETSI GS QKD 014 KMS.
type SimulatorConfig struct {
	SourceKMEID   string
	TargetKMEID   string
	MasterSAEID   string
	SlaveSAEID    string
	KeySizeBits   int
	MaxKeyCount   int
	InitialKeys   int
	KeysPerSec    float64
	MaxPerRequest int
	ResponseDelay time.Duration
}

func (c SimulatorConfig) withDefaults() SimulatorConfig {
	if c.SourceKMEID == "" {
		c.SourceKMEID = "KME-MASTER"
	}
	if c.TargetKMEID == "" {
		c.TargetKMEID = "KME-SLAVE"
	}
	if c.MasterSAEID == "" {
		c.MasterSAEID = "SAE-DEBTOR"
	}
	if c.SlaveSAEID == "" {
		c.SlaveSAEID = "SAE-CREDITOR"
	}
	if c.KeySizeBits == 0 {
		c.KeySizeBits = defaultKeySizeBits
	}
	if c.MaxKeyCount == 0 {
		c.MaxKeyCount = 1024
	}
	if c.MaxPerRequest == 0 {
		c.MaxPerRequest = defaultMaxPerReq
	}
	if c.InitialKeys < 0 {
		c.InitialKeys = 0
	}
	if c.InitialKeys > c.MaxKeyCount {
		c.InitialKeys = c.MaxKeyCount
	}
	return c
}

type storedKey struct {
	id     string
	raw    []byte
	issued bool
}

// Simulator is a software KMS that implements the three ETSI GS QKD 014 endpoints.
// It models a finite generation rate and a bounded key pool. It is not a QKD device.
type Simulator struct {
	cfg SimulatorConfig

	mu        sync.Mutex
	available []*storedKey
	issued    map[string]*storedKey

	ln     net.Listener
	server *http.Server
	stop   chan struct{}
	wg     sync.WaitGroup
}

// NewSimulator builds a simulator. Call Start to listen.
func NewSimulator(cfg SimulatorConfig) *Simulator {
	cfg = cfg.withDefaults()
	s := &Simulator{
		cfg:    cfg,
		issued: make(map[string]*storedKey),
		stop:   make(chan struct{}),
	}
	for i := 0; i < cfg.InitialKeys; i++ {
		k, err := mintKey(cfg.KeySizeBits)
		if err != nil {
			break
		}
		s.available = append(s.available, k)
	}
	return s
}

func mintKey(sizeBits int) (*storedKey, error) {
	n := sizeBits / 8
	if n <= 0 {
		n = 32
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return nil, err
	}
	id, err := newUUID()
	if err != nil {
		return nil, err
	}
	return &storedKey{id: id, raw: raw}, nil
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

// Handler returns the HTTP handler for the three ETSI endpoints.
func (s *Simulator) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/keys/", s.route)
	return mux
}

func (s *Simulator) route(w http.ResponseWriter, r *http.Request) {
	if s.cfg.ResponseDelay > 0 {
		timer := time.NewTimer(s.cfg.ResponseDelay)
		select {
		case <-r.Context().Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
	// Path: /api/v1/keys/{id}/{status|enc_keys|dec_keys}
	rest := r.URL.Path[len("/api/v1/keys/"):]
	slash := -1
	for i := 0; i < len(rest); i++ {
		if rest[i] == '/' {
			slash = i
			break
		}
	}
	if slash <= 0 || slash == len(rest)-1 {
		writeAPIError(w, http.StatusNotFound, "unknown path")
		return
	}
	id := rest[:slash]
	action := rest[slash+1:]
	switch action {
	case "status":
		if r.Method != http.MethodGet {
			writeAPIError(w, http.StatusMethodNotAllowed, "GET required")
			return
		}
		s.handleStatus(w, r, id)
	case "enc_keys":
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, "GET or POST required")
			return
		}
		s.handleEncKeys(w, r, id)
	case "dec_keys":
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, "GET or POST required")
			return
		}
		s.handleDecKeys(w, r, id)
	default:
		writeAPIError(w, http.StatusNotFound, "unknown method")
	}
}

func (s *Simulator) handleStatus(w http.ResponseWriter, r *http.Request, slaveSAE string) {
	if slaveSAE != s.cfg.SlaveSAEID {
		writeAPIError(w, http.StatusBadRequest, "unknown slave SAE ID")
		return
	}
	s.mu.Lock()
	stored := len(s.available)
	s.mu.Unlock()
	master := r.Header.Get("X-SAE-ID")
	if master == "" {
		master = s.cfg.MasterSAEID
	}
	writeJSON(w, http.StatusOK, Status{
		SourceKMEID:      s.cfg.SourceKMEID,
		TargetKMEID:      s.cfg.TargetKMEID,
		MasterSAEID:      master,
		SlaveSAEID:       s.cfg.SlaveSAEID,
		KeySize:          s.cfg.KeySizeBits,
		StoredKeyCount:   stored,
		MaxKeyCount:      s.cfg.MaxKeyCount,
		MaxKeyPerRequest: s.cfg.MaxPerRequest,
		MaxKeySize:       1024,
		MinKeySize:       64,
		MaxSAEIDCount:    0,
	})
}

func (s *Simulator) handleEncKeys(w http.ResponseWriter, r *http.Request, slaveSAE string) {
	if slaveSAE != s.cfg.SlaveSAEID {
		writeAPIError(w, http.StatusBadRequest, "unknown slave SAE ID")
		return
	}
	number, size, err := parseKeyRequest(r, s.cfg.KeySizeBits)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	if number > s.cfg.MaxPerRequest {
		writeAPIError(w, http.StatusBadRequest, "number exceeds max_key_per_request")
		return
	}
	if size%8 != 0 {
		writeAPIError(w, http.StatusBadRequest, "size shall be a multiple of 8")
		return
	}
	if size != s.cfg.KeySizeBits {
		writeAPIError(w, http.StatusBadRequest, "unsupported key size")
		return
	}

	s.mu.Lock()
	if len(s.available) < number {
		s.mu.Unlock()
		writeAPIError(w, http.StatusServiceUnavailable, "insufficient keys in pool")
		return
	}
	out := KeyContainer{Keys: make([]Key, 0, number)}
	for i := 0; i < number; i++ {
		k := s.available[0]
		s.available = s.available[1:]
		k.issued = true
		s.issued[k.id] = k
		out.Keys = append(out.Keys, Key{
			KeyID: k.id,
			Key:   base64.StdEncoding.EncodeToString(k.raw),
		})
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

func (s *Simulator) handleDecKeys(w http.ResponseWriter, r *http.Request, masterSAE string) {
	if masterSAE != s.cfg.MasterSAEID {
		writeAPIError(w, http.StatusBadRequest, "unknown master SAE ID")
		return
	}
	ids, err := parseKeyIDs(r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := KeyContainer{Keys: make([]Key, 0, len(ids))}
	for _, id := range ids {
		k, ok := s.issued[id]
		if !ok {
			writeAPIError(w, http.StatusBadRequest, "one or more keys specified are not found on KME")
			return
		}
		out.Keys = append(out.Keys, Key{
			KeyID: k.id,
			Key:   base64.StdEncoding.EncodeToString(k.raw),
		})
	}
	// ETSI GS QKD 014 clause 5.4: keys provided to the SAE are removed from the
	// pool. The same key_ID cannot be fetched twice.
	for _, id := range ids {
		delete(s.issued, id)
	}
	writeJSON(w, http.StatusOK, out)
}

func parseKeyRequest(r *http.Request, defaultSize int) (number, size int, err error) {
	number = 1
	size = defaultSize
	if r.Method == http.MethodGet {
		if v := r.URL.Query().Get("number"); v != "" {
			number, err = strconv.Atoi(v)
			if err != nil || number <= 0 {
				return 0, 0, fmt.Errorf("invalid number")
			}
		}
		if v := r.URL.Query().Get("size"); v != "" {
			size, err = strconv.Atoi(v)
			if err != nil || size <= 0 {
				return 0, 0, fmt.Errorf("invalid size")
			}
		}
		return number, size, nil
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	if err != nil {
		return 0, 0, err
	}
	if len(raw) == 0 {
		return number, size, nil
	}
	var req KeyRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return 0, 0, fmt.Errorf("invalid key request")
	}
	if req.Number > 0 {
		number = req.Number
	}
	if req.Size > 0 {
		size = req.Size
	}
	return number, size, nil
}

func parseKeyIDs(r *http.Request) ([]string, error) {
	if r.Method == http.MethodGet {
		id := r.URL.Query().Get("key_ID")
		if id == "" {
			return nil, fmt.Errorf("key_ID required")
		}
		return []string{id}, nil
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	if err != nil {
		return nil, err
	}
	var req KeyIDsRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, fmt.Errorf("invalid key IDs request")
	}
	if len(req.KeyIDs) == 0 {
		return nil, fmt.Errorf("key_IDs required")
	}
	ids := make([]string, 0, len(req.KeyIDs))
	for _, k := range req.KeyIDs {
		if k.KeyID == "" {
			return nil, fmt.Errorf("empty key_ID")
		}
		ids = append(ids, k.KeyID)
	}
	return ids, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeAPIError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"message": msg})
}

// Start listens on addr (use "127.0.0.1:0" for an ephemeral port) and begins key generation.
func (s *Simulator) Start(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.ln = ln
	s.server = &http.Server{Handler: s.Handler()}
	s.wg.Add(2)
	go func() {
		defer s.wg.Done()
		_ = s.server.Serve(ln)
	}()
	go s.generateLoop()
	return nil
}

func (s *Simulator) generateLoop() {
	defer s.wg.Done()
	if s.cfg.KeysPerSec <= 0 {
		<-s.stop
		return
	}
	interval := time.Duration(float64(time.Second) / s.cfg.KeysPerSec)
	if interval < time.Millisecond {
		interval = time.Millisecond
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
			s.mu.Lock()
			if len(s.available) < s.cfg.MaxKeyCount {
				if k, err := mintKey(s.cfg.KeySizeBits); err == nil {
					s.available = append(s.available, k)
				}
			}
			s.mu.Unlock()
		}
	}
}

// URL is the base URL of a started simulator.
func (s *Simulator) URL() string {
	if s.ln == nil {
		return ""
	}
	return "http://" + s.ln.Addr().String()
}

// Stored returns the current unused key count.
func (s *Simulator) Stored() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.available)
}

// Close stops HTTP serving and key generation.
func (s *Simulator) Close() error {
	select {
	case <-s.stop:
	default:
		close(s.stop)
	}
	var err error
	if s.server != nil {
		err = s.server.Close()
	}
	s.wg.Wait()
	return err
}
