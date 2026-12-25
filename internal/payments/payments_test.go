package payments

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/narditech/pqc-instant-payments-lab/internal/crypto"
	"github.com/narditech/pqc-instant-payments-lab/internal/qkd"
)

type fixture struct {
	debtor   *crypto.Identity
	creditor *crypto.Identity
	dPub     *crypto.PublicIdentity
	cPub     *crypto.PublicIdentity
	kms      *qkd.Simulator
	src      *qkd.Source
	proc     *Processor
	tel      *qkd.Telemetry
}

func setup(t *testing.T, cfg qkd.SimulatorConfig, timeout time.Duration) *fixture {
	t.Helper()
	if cfg.MasterSAEID == "" {
		cfg.MasterSAEID = "SAE-DEBTOR"
	}
	if cfg.SlaveSAEID == "" {
		cfg.SlaveSAEID = "SAE-CREDITOR"
	}
	debtor, err := crypto.GenerateIdentity("SAE-DEBTOR")
	if err != nil {
		t.Fatal(err)
	}
	creditor, err := crypto.GenerateIdentity("SAE-CREDITOR")
	if err != nil {
		t.Fatal(err)
	}
	dPub, _ := debtor.Public()
	cPub, _ := creditor.Public()
	kms := qkd.NewSimulator(cfg)
	if err := kms.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = kms.Close() })
	if timeout == 0 {
		timeout = time.Second
	}
	client := qkd.NewClient(kms.URL(), "SAE-DEBTOR", timeout)
	src := qkd.NewSource(client, "SAE-CREDITOR", "SAE-DEBTOR", 4)
	proc := NewProcessor(creditor, map[string]*crypto.PublicIdentity{
		"SAE-DEBTOR":   dPub,
		"SAE-CREDITOR": cPub,
	}, src)
	proc.AllowClassical = true
	proc.Credit("SAE-DEBTOR", 1_000_000)
	return &fixture{debtor: debtor, creditor: creditor, dPub: dPub, cPub: cPub, kms: kms, src: src, proc: proc, tel: &qkd.Telemetry{}}
}

func sampleInst(seq int) Instruction {
	return Instruction{
		EndToEndID:     fmt.Sprintf("E2E-PAY-%08d", seq),
		IdempotencyKey: fmt.Sprintf("IDEM-PAY-%08d", seq),
		AmountMinor:    150,
		Currency:       "BRL",
		DebtorKey:      "SAE-DEBTOR",
		CreditorKey:    "SAE-CREDITOR",
		Timestamp:      time.Now().UTC(),
	}
}

func TestValidRoundTripAllModes(t *testing.T) {
	fx := setup(t, qkd.SimulatorConfig{InitialKeys: 32, KeysPerSec: 0, MaxKeyCount: 32}, 0)
	ctx := context.Background()
	for i, mode := range []crypto.Mode{crypto.ModeClassical, crypto.ModePQC, crypto.ModeHybrid} {
		inst := sampleInst(i + 1)
		env, _, err := Seal(ctx, mode, fx.debtor, fx.cPub, inst, fx.src, fx.tel)
		if err != nil {
			t.Fatalf("%s seal: %v", mode, err)
		}
		st, err := fx.proc.Process(ctx, env)
		if err != nil {
			t.Fatalf("%s process: %v", mode, err)
		}
		if st.AmountMinor != 150 || st.Replayed {
			t.Fatalf("%s settlement %+v", mode, st)
		}
	}
	if fx.proc.SettledCount() != 3 {
		t.Fatalf("settled %d", fx.proc.SettledCount())
	}
	if fx.tel.QKDHybridUsed.Load() != 1 {
		t.Fatalf("hybrid used %d", fx.tel.QKDHybridUsed.Load())
	}
}

func TestTamperedEnvelopeRejected(t *testing.T) {
	fx := setup(t, qkd.SimulatorConfig{InitialKeys: 8, KeysPerSec: 0}, 0)
	ctx := context.Background()
	env, _, err := Seal(ctx, crypto.ModePQC, fx.debtor, fx.cPub, sampleInst(1), fx.src, fx.tel)
	if err != nil {
		t.Fatal(err)
	}
	env.Ciphertext[3] ^= 0x01
	if _, err := fx.proc.Process(ctx, env); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}

	env, _, err = Seal(ctx, crypto.ModeClassical, fx.debtor, fx.cPub, sampleInst(2), fx.src, fx.tel)
	if err != nil {
		t.Fatal(err)
	}
	env.Ed25519Sig[2] ^= 0x01
	if _, err := fx.proc.Process(ctx, env); err == nil {
		t.Fatal("tampered signature accepted")
	}
	if fx.proc.SettledCount() != 0 {
		t.Fatal("tampered payments settled")
	}
}

func TestClassicalEnvelopeRefusedByDefault(t *testing.T) {
	fx := setup(t, qkd.SimulatorConfig{InitialKeys: 8, KeysPerSec: 0}, 0)
	fx.proc.AllowClassical = false
	// What a quantum attacker would hold: the Ed25519 key and nothing else.
	forger := &crypto.Identity{ID: "SAE-DEBTOR", Ed25519: fx.debtor.Ed25519}
	env, _, err := Seal(context.Background(), crypto.ModeClassical, forger, fx.cPub, sampleInst(1), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.proc.Process(context.Background(), env); !errors.Is(err, ErrClassicalRefused) {
		t.Fatalf("got %v, want the classical envelope refused", err)
	}
	if fx.proc.SettledCount() != 0 || fx.proc.Balance("SAE-DEBTOR") != 1_000_000 {
		t.Fatal("a classical-only signature moved money")
	}
}

func TestIdempotentReplayAndConflict(t *testing.T) {
	fx := setup(t, qkd.SimulatorConfig{InitialKeys: 4, KeysPerSec: 0}, 0)
	ctx := context.Background()
	inst := sampleInst(7)
	env, _, err := Seal(ctx, crypto.ModeClassical, fx.debtor, fx.cPub, inst, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	st1, err := fx.proc.Process(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	st2, err := fx.proc.Process(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	if !st2.Replayed || st2.PaymentID != st1.PaymentID {
		t.Fatalf("expected replay, got %+v", st2)
	}
	if fx.proc.Balance("SAE-DEBTOR") != 1_000_000-150 {
		t.Fatalf("balance moved twice: %d", fx.proc.Balance("SAE-DEBTOR"))
	}

	conflict := inst
	conflict.AmountMinor = 999
	env2, _, err := Seal(ctx, crypto.ModeClassical, fx.debtor, fx.cPub, conflict, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.proc.Process(ctx, env2); err == nil || err.Error() != "idempotency_key_conflict" {
		t.Fatalf("expected conflict, got %v", err)
	}
}

func TestEndToEndReplayRejected(t *testing.T) {
	fx := setup(t, qkd.SimulatorConfig{InitialKeys: 4, KeysPerSec: 0}, 0)
	ctx := context.Background()
	inst := sampleInst(3)
	env, _, err := Seal(ctx, crypto.ModePQC, fx.debtor, fx.cPub, inst, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.proc.Process(ctx, env); err != nil {
		t.Fatal(err)
	}
	inst.IdempotencyKey = "IDEM-PAY-OTHER3"
	env2, _, err := Seal(ctx, crypto.ModePQC, fx.debtor, fx.cPub, inst, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.proc.Process(ctx, env2); err == nil {
		t.Fatal("replayed end_to_end_id accepted")
	}
}

func TestQKDExhaustionFallsBackWithoutDropping(t *testing.T) {
	fx := setup(t, qkd.SimulatorConfig{InitialKeys: 5, KeysPerSec: 0, MaxKeyCount: 5}, 0)
	ctx := context.Background()
	const n = 20
	for i := 0; i < n; i++ {
		env, path, err := Seal(ctx, crypto.ModeHybrid, fx.debtor, fx.cPub, sampleInst(100+i), fx.src, fx.tel)
		if err != nil {
			t.Fatalf("seq %d seal: %v", i, err)
		}
		if _, err := fx.proc.Process(ctx, env); err != nil {
			t.Fatalf("seq %d process path=%s: %v", i, path, err)
		}
	}
	if fx.proc.SettledCount() != n {
		t.Fatalf("dropped payments: settled %d want %d", fx.proc.SettledCount(), n)
	}
	snap := fx.tel.Snapshot()
	if snap.QKDHybridUsed == 0 {
		t.Fatal("expected some hybrid payments while the pool had keys")
	}
	if snap.PQCFallbackExhausted == 0 {
		t.Fatal("expected fallback after pool exhaustion")
	}
	if snap.QKDHybridUsed+snap.PQCFallbackExhausted+snap.PQCFallbackError != n {
		t.Fatalf("telemetry %+v does not add up to %d", snap, n)
	}
}

func TestKMSTimeoutFallsBack(t *testing.T) {
	fx := setup(t, qkd.SimulatorConfig{InitialKeys: 8, KeysPerSec: 0, ResponseDelay: 150 * time.Millisecond}, 30*time.Millisecond)
	ctx := context.Background()
	env, path, err := Seal(ctx, crypto.ModeHybrid, fx.debtor, fx.cPub, sampleInst(1), fx.src, fx.tel)
	if err != nil {
		t.Fatal(err)
	}
	if path != PathFallbackError {
		t.Fatalf("path=%s", path)
	}
	if env.Mode != crypto.ModePQC {
		t.Fatalf("mode=%s", env.Mode)
	}
	if _, err := fx.proc.Process(ctx, env); err != nil {
		t.Fatal(err)
	}
	if fx.tel.PQCFallbackError.Load() != 1 {
		t.Fatalf("error fallback count %d", fx.tel.PQCFallbackError.Load())
	}
}

func TestKMSUnreachableFallsBack(t *testing.T) {
	fx := setup(t, qkd.SimulatorConfig{InitialKeys: 4, KeysPerSec: 0}, 0)
	_ = fx.kms.Close()
	fx.src.Client = qkd.NewClient("http://127.0.0.1:1", "SAE-DEBTOR", 40*time.Millisecond)
	ctx := context.Background()
	env, path, err := Seal(ctx, crypto.ModeHybrid, fx.debtor, fx.cPub, sampleInst(2), fx.src, fx.tel)
	if err != nil {
		t.Fatal(err)
	}
	if path != PathFallbackError {
		t.Fatalf("path=%s", path)
	}
	if _, err := fx.proc.Process(ctx, env); err != nil {
		t.Fatal(err)
	}
}

func TestKMSLostAfterSealingStillSettles(t *testing.T) {
	fx := setup(t, qkd.SimulatorConfig{InitialKeys: 8, KeysPerSec: 0}, 0)
	ctx := context.Background()
	const n = 6
	for i := 1; i <= n; i++ {
		if i == 2 {
			_ = fx.kms.Close() // three keys are still cached on the debtor side
		}
		st, env, path, err := Submit(ctx, crypto.ModeHybrid, fx.debtor, fx.cPub, sampleInst(i), fx.src, fx.tel, fx.proc.Process)
		if err != nil || st.Replayed {
			t.Fatalf("payment %d path=%s: %+v %v", i, path, st, err)
		}
		if i > 1 && env.Mode != crypto.ModePQC {
			t.Fatalf("payment %d settled in %s without a KMS", i, env.Mode)
		}
	}
	if fx.proc.SettledCount() != n || fx.proc.Balance("SAE-DEBTOR") != 1_000_000-n*150 {
		t.Fatalf("settled %d, balance %d", fx.proc.SettledCount(), fx.proc.Balance("SAE-DEBTOR"))
	}
	snap := fx.tel.Snapshot()
	if snap.PQCResealed != 3 || snap.PQCFallbackError != 2 {
		t.Fatalf("telemetry %+v", snap)
	}
}

func TestHybridRetrySurvivesSingleUseKey(t *testing.T) {
	fx := setup(t, qkd.SimulatorConfig{InitialKeys: 8, KeysPerSec: 0}, 0)
	ctx := context.Background()
	env, _, err := Seal(ctx, crypto.ModeHybrid, fx.debtor, fx.cPub, sampleInst(1), fx.src, fx.tel)
	if err != nil {
		t.Fatal(err)
	}
	const n = 8
	var wg sync.WaitGroup
	var commits atomic.Int64
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			st, err := fx.proc.Process(ctx, env)
			if err != nil {
				t.Errorf("process: %v", err)
				return
			}
			if !st.Replayed {
				commits.Add(1)
			}
		}()
	}
	wg.Wait()
	if commits.Load() != 1 || fx.proc.SettledCount() != 1 {
		t.Fatalf("commits=%d settled=%d", commits.Load(), fx.proc.SettledCount())
	}
}

func TestLateRetryLearnsThePaymentSettled(t *testing.T) {
	fx := setup(t, qkd.SimulatorConfig{InitialKeys: 4, KeysPerSec: 0}, 0)
	ctx := context.Background()
	inst := sampleInst(1)
	env, _, _ := Seal(ctx, crypto.ModePQC, fx.debtor, fx.cPub, inst, nil, nil)
	if _, err := fx.proc.Process(ctx, env); err != nil {
		t.Fatal(err)
	}
	fx.proc.Clock = func() time.Time { return time.Now().Add(time.Hour) }
	sealedAgain, _, _ := Seal(ctx, crypto.ModePQC, fx.debtor, fx.cPub, inst, nil, nil)
	for name, e := range map[string]*crypto.Envelope{"same envelope": env, "sealed again": sealedAgain} {
		if st, err := fx.proc.Process(ctx, e); err != nil || !st.Replayed {
			t.Fatalf("%s: %+v %v", name, st, err)
		}
	}
	unknown, _, _ := Seal(ctx, crypto.ModePQC, fx.debtor, fx.cPub, sampleInst(2), nil, nil)
	if _, err := fx.proc.Process(ctx, unknown); err == nil {
		t.Fatal("a payment first seen outside the window settled")
	}
}

func TestForgedEnvelopeDoesNotUseUpAKey(t *testing.T) {
	fx := setup(t, qkd.SimulatorConfig{InitialKeys: 8, KeysPerSec: 0}, 0)
	ctx := context.Background()
	env, _, err := Seal(ctx, crypto.ModeHybrid, fx.debtor, fx.cPub, sampleInst(1), fx.src, fx.tel)
	if err != nil {
		t.Fatal(err)
	}
	forged := *env
	forged.MLDSASig = bytes.Clone(env.MLDSASig)
	forged.MLDSASig[0] ^= 0x01
	if _, err := fx.proc.Process(ctx, &forged); err == nil {
		t.Fatal("forged envelope accepted")
	}
	if _, err := fx.proc.Process(ctx, env); err != nil {
		t.Fatalf("the genuine envelope lost its key: %v", err)
	}
}

func TestConcurrentBurst(t *testing.T) {
	fx := setup(t, qkd.SimulatorConfig{InitialKeys: 256, KeysPerSec: 200, MaxKeyCount: 512}, 0)
	ctx := context.Background()
	const workers = 8
	const per = 25
	var wg sync.WaitGroup
	var failed atomic.Int64
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func(w int) {
			defer wg.Done()
			for i := 0; i < per; i++ {
				seq := w*per + i + 1
				mode := crypto.ModeHybrid
				if seq%3 == 0 {
					mode = crypto.ModePQC
				} else if seq%3 == 1 {
					mode = crypto.ModeClassical
				}
				env, _, err := Seal(ctx, mode, fx.debtor, fx.cPub, sampleInst(seq), fx.src, fx.tel)
				if err != nil {
					failed.Add(1)
					continue
				}
				if _, err := fx.proc.Process(ctx, env); err != nil {
					failed.Add(1)
				}
			}
		}(w)
	}
	wg.Wait()
	if failed.Load() != 0 {
		t.Fatalf("failed %d", failed.Load())
	}
	if fx.proc.SettledCount() != workers*per {
		t.Fatalf("settled %d", fx.proc.SettledCount())
	}
}

func TestConcurrentIdempotentRetries(t *testing.T) {
	fx := setup(t, qkd.SimulatorConfig{InitialKeys: 4, KeysPerSec: 0}, 0)
	ctx := context.Background()
	inst := sampleInst(42)
	env, _, err := Seal(ctx, crypto.ModeClassical, fx.debtor, fx.cPub, inst, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	const n = 8
	var wg sync.WaitGroup
	var commits atomic.Int64
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			st, err := fx.proc.Process(ctx, env)
			if err != nil {
				t.Errorf("process: %v", err)
				return
			}
			if !st.Replayed {
				commits.Add(1)
			}
		}()
	}
	wg.Wait()
	if commits.Load() != 1 {
		t.Fatalf("commits=%d", commits.Load())
	}
	if fx.proc.SettledCount() != 1 {
		t.Fatalf("settled %d", fx.proc.SettledCount())
	}
}

func TestHTTPPay(t *testing.T) {
	fx := setup(t, qkd.SimulatorConfig{InitialKeys: 8, KeysPerSec: 0}, 0)
	srv := &Server{Processor: fx.proc, Telemetry: fx.tel}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	env, _, err := Seal(context.Background(), crypto.ModePQC, fx.debtor, fx.cPub, sampleInst(9), fx.src, fx.tel)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(env)
	resp, err := http.Post(ts.URL+"/v1/payments", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestInstructionRejectsFloatLikeCurrencyAndZeroAmount(t *testing.T) {
	now := time.Now().UTC()
	in := sampleInst(1)
	in.AmountMinor = 0
	if err := in.Validate(now); err == nil {
		t.Fatal("zero amount accepted")
	}
	in = sampleInst(1)
	in.Currency = "brl"
	if err := in.Validate(now); err == nil {
		t.Fatal("lowercase currency accepted")
	}
}

func TestStaleTimestampRejected(t *testing.T) {
	fx := setup(t, qkd.SimulatorConfig{InitialKeys: 2, KeysPerSec: 0}, 0)
	inst := sampleInst(5)
	inst.Timestamp = time.Now().UTC().Add(-10 * time.Minute)
	env, _, err := Seal(context.Background(), crypto.ModeClassical, fx.debtor, fx.cPub, inst, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.proc.Process(context.Background(), env); err == nil {
		t.Fatal("stale timestamp accepted")
	}
}

func TestHTTPKeyUnavailableIs503(t *testing.T) {
	fx := setup(t, qkd.SimulatorConfig{InitialKeys: 8, KeysPerSec: 0}, 0)
	env, _, err := Seal(context.Background(), crypto.ModeHybrid, fx.debtor, fx.cPub, sampleInst(1), fx.src, fx.tel)
	if err != nil {
		t.Fatal(err)
	}
	_ = fx.kms.Close()
	ts := httptest.NewServer((&Server{Processor: fx.proc, Telemetry: fx.tel}).Handler())
	t.Cleanup(ts.Close)
	body, _ := json.Marshal(env)
	resp, err := http.Post(ts.URL+"/v1/payments", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status %d", resp.StatusCode)
	}
}
