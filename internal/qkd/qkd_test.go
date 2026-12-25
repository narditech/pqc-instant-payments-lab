package qkd

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"
)

func startSim(t *testing.T, cfg SimulatorConfig) *Simulator {
	t.Helper()
	s := NewSimulator(cfg)
	if err := s.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestETSI014RoundTrip(t *testing.T) {
	s := startSim(t, SimulatorConfig{InitialKeys: 16, KeysPerSec: 0, MaxKeyCount: 32})
	c := NewClient(s.URL(), "SAE-DEBTOR", time.Second)
	ctx := context.Background()

	st, err := c.Status(ctx, "SAE-CREDITOR")
	if err != nil {
		t.Fatal(err)
	}
	if st.StoredKeyCount != 16 {
		t.Fatalf("stored_key_count=%d", st.StoredKeyCount)
	}
	if st.KeySize != 256 {
		t.Fatalf("key_size=%d", st.KeySize)
	}

	enc, err := c.EncKeys(ctx, "SAE-CREDITOR", 2, 256)
	if err != nil {
		t.Fatal(err)
	}
	if len(enc.Keys) != 2 {
		t.Fatalf("got %d keys", len(enc.Keys))
	}

	dec, err := c.DecKeys(ctx, "SAE-DEBTOR", []string{enc.Keys[0].KeyID, enc.Keys[1].KeyID})
	if err != nil {
		t.Fatal(err)
	}
	if dec.Keys[0].Key != enc.Keys[0].Key || dec.Keys[1].Key != enc.Keys[1].Key {
		t.Fatal("dec_keys material does not match enc_keys")
	}

	st, err = c.Status(ctx, "SAE-CREDITOR")
	if err != nil {
		t.Fatal(err)
	}
	if st.StoredKeyCount != 14 {
		t.Fatalf("after issue stored_key_count=%d", st.StoredKeyCount)
	}
}

func TestETSI014GETEncKeys(t *testing.T) {
	s := startSim(t, SimulatorConfig{InitialKeys: 4, KeysPerSec: 0})
	resp, err := http.Get(s.URL() + "/api/v1/keys/SAE-CREDITOR/enc_keys?number=1&size=256")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var kc KeyContainer
	if err := json.NewDecoder(resp.Body).Decode(&kc); err != nil {
		t.Fatal(err)
	}
	if len(kc.Keys) != 1 || kc.Keys[0].KeyID == "" {
		t.Fatalf("unexpected container %+v", kc)
	}
}

func TestPoolExhaustion(t *testing.T) {
	s := startSim(t, SimulatorConfig{InitialKeys: 1, KeysPerSec: 0, MaxKeyCount: 1})
	c := NewClient(s.URL(), "SAE-DEBTOR", time.Second)
	src := NewSource(c, "SAE-CREDITOR", "SAE-DEBTOR", 1)
	ctx := context.Background()
	if _, err := src.Take(ctx); err != nil {
		t.Fatal(err)
	}
	_, err := src.Take(ctx)
	if err == nil {
		t.Fatal("expected exhaustion")
	}
	if !ClassifyFallback(err) {
		t.Fatalf("exhaustion not classified: %v", err)
	}
}

func TestKeyGenerationRateFillsPool(t *testing.T) {
	s := startSim(t, SimulatorConfig{InitialKeys: 0, KeysPerSec: 50, MaxKeyCount: 8})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if s.Stored() > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("generator produced no keys")
}

func TestUnreachableKMS(t *testing.T) {
	c := NewClient("http://127.0.0.1:1", "SAE-DEBTOR", 50*time.Millisecond)
	_, err := c.EncKeys(context.Background(), "SAE-CREDITOR", 1, 256)
	if err == nil {
		t.Fatal("expected unreachable error")
	}
	if ClassifyFallback(err) {
		t.Fatal("unreachable classified as exhaustion")
	}
}

func TestSlowKMSTimesOut(t *testing.T) {
	s := startSim(t, SimulatorConfig{InitialKeys: 4, KeysPerSec: 0, ResponseDelay: 200 * time.Millisecond})
	c := NewClient(s.URL(), "SAE-DEBTOR", 40*time.Millisecond)
	_, err := c.Status(context.Background(), "SAE-CREDITOR")
	if err == nil {
		t.Fatal("expected timeout")
	}
}

func TestSourceBatching(t *testing.T) {
	s := startSim(t, SimulatorConfig{InitialKeys: 16, KeysPerSec: 0, MaxKeyCount: 16})
	c := NewClient(s.URL(), "SAE-DEBTOR", time.Second)
	src := NewSource(c, "SAE-CREDITOR", "SAE-DEBTOR", 4)
	ctx := context.Background()
	seen := map[string]bool{}
	for i := 0; i < 4; i++ {
		m, err := src.Take(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if seen[m.KeyID] {
			t.Fatal("duplicate key id from cache")
		}
		seen[m.KeyID] = true
		got, err := src.Fetch(ctx, m.KeyID)
		if err != nil {
			t.Fatal(err)
		}
		if string(got.Key) != string(m.Key) {
			t.Fatal("fetched key mismatch")
		}
	}
	if s.Stored() != 12 {
		t.Fatalf("batch of 4 should leave 12, stored=%d", s.Stored())
	}
}

func TestDecKeysDeliversEachKeyOnce(t *testing.T) {
	s := startSim(t, SimulatorConfig{InitialKeys: 4, KeysPerSec: 0})
	c := NewClient(s.URL(), "SAE-DEBTOR", time.Second)
	ctx := context.Background()
	enc, err := c.EncKeys(ctx, "SAE-CREDITOR", 1, 256)
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{enc.Keys[0].KeyID}
	if _, err := c.DecKeys(ctx, "SAE-DEBTOR", ids); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DecKeys(ctx, "SAE-DEBTOR", ids); err == nil {
		t.Fatal("the KME delivered the same key twice")
	}
}

func TestSlowKMSDoesNotQueuePayments(t *testing.T) {
	const timeout = 100 * time.Millisecond
	s := startSim(t, SimulatorConfig{InitialKeys: 64, KeysPerSec: 0, ResponseDelay: 5 * timeout})
	src := NewSource(NewClient(s.URL(), "SAE-DEBTOR", timeout), "SAE-CREDITOR", "SAE-DEBTOR", 8)
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := src.Take(context.Background()); err == nil {
				t.Error("expected the KMS timeout")
			}
		}()
	}
	wg.Wait()
	if took := time.Since(start); took > 3*timeout {
		t.Fatalf("eight callers took %v, one timeout is %v", took, timeout)
	}
}
