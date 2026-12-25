package qkd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Status is the ETSI GS QKD 014 Status data format.
type Status struct {
	SourceKMEID      string `json:"source_KME_ID"`
	TargetKMEID      string `json:"target_KME_ID"`
	MasterSAEID      string `json:"master_SAE_ID"`
	SlaveSAEID       string `json:"slave_SAE_ID"`
	KeySize          int    `json:"key_size"`
	StoredKeyCount   int    `json:"stored_key_count"`
	MaxKeyCount      int    `json:"max_key_count"`
	MaxKeyPerRequest int    `json:"max_key_per_request"`
	MaxKeySize       int    `json:"max_key_size"`
	MinKeySize       int    `json:"min_key_size"`
	MaxSAEIDCount    int    `json:"max_SAE_ID_count"`
}

// KeyRequest is the ETSI GS QKD 014 Key request data format.
type KeyRequest struct {
	Number int `json:"number,omitempty"`
	Size   int `json:"size,omitempty"`
}

// Key is one entry in a Key container.
type Key struct {
	KeyID string `json:"key_ID"`
	Key   string `json:"key"`
}

// KeyContainer is the ETSI GS QKD 014 Key container data format.
type KeyContainer struct {
	Keys []Key `json:"keys"`
}

// KeyID is one entry in the Key IDs data format.
type KeyID struct {
	KeyID string `json:"key_ID"`
}

// KeyIDsRequest is the ETSI GS QKD 014 Key IDs data format.
type KeyIDsRequest struct {
	KeyIDs []KeyID `json:"key_IDs"`
}

// APIError is the ETSI GS QKD 014 error body, plus the HTTP status.
type APIError struct {
	Status  int
	Message string `json:"message"`
}

func (e *APIError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("qkd kms http %d", e.Status)
	}
	return fmt.Sprintf("qkd kms http %d: %s", e.Status, e.Message)
}

// Client talks to an ETSI GS QKD 014 KME.
type Client struct {
	BaseURL   string
	HTTP      *http.Client
	MasterSAE string
	Timeout   time.Duration
}

// NewClient builds a client with a bounded timeout. A timeout of zero uses 250ms.
func NewClient(baseURL, masterSAE string, timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = 250 * time.Millisecond
	}
	return &Client{
		BaseURL:   strings.TrimRight(baseURL, "/"),
		MasterSAE: masterSAE,
		Timeout:   timeout,
		HTTP: &http.Client{
			Timeout: timeout,
		},
	}
}

func (c *Client) Status(ctx context.Context, slaveSAE string) (*Status, error) {
	var st Status
	path := fmt.Sprintf("/api/v1/keys/%s/status", url.PathEscape(slaveSAE))
	if err := c.do(ctx, http.MethodGet, path, nil, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func (c *Client) EncKeys(ctx context.Context, slaveSAE string, number, sizeBits int) (*KeyContainer, error) {
	if number <= 0 {
		number = 1
	}
	body, err := json.Marshal(KeyRequest{Number: number, Size: sizeBits})
	if err != nil {
		return nil, err
	}
	var kc KeyContainer
	path := fmt.Sprintf("/api/v1/keys/%s/enc_keys", url.PathEscape(slaveSAE))
	if err := c.do(ctx, http.MethodPost, path, body, &kc); err != nil {
		return nil, err
	}
	return &kc, nil
}

func (c *Client) DecKeys(ctx context.Context, masterSAE string, keyIDs []string) (*KeyContainer, error) {
	req := KeyIDsRequest{KeyIDs: make([]KeyID, 0, len(keyIDs))}
	for _, id := range keyIDs {
		req.KeyIDs = append(req.KeyIDs, KeyID{KeyID: id})
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	var kc KeyContainer
	path := fmt.Sprintf("/api/v1/keys/%s/dec_keys", url.PathEscape(masterSAE))
	if err := c.do(ctx, http.MethodPost, path, body, &kc); err != nil {
		return nil, err
	}
	return &kc, nil
}

func (c *Client) do(ctx context.Context, method, path string, body []byte, out any) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && c.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rdr)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.MasterSAE != "" {
		req.Header.Set("X-SAE-ID", c.MasterSAE)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{Status: resp.StatusCode}
		_ = json.Unmarshal(raw, apiErr)
		if apiErr.Message == "" {
			apiErr.Message = strings.TrimSpace(string(raw))
		}
		return apiErr
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("qkd kms decode: %w", err)
	}
	return nil
}
