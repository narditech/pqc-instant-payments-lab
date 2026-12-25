package harness

import (
	"context"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/narditech/pqc-instant-payments-lab/internal/crypto"
	"github.com/narditech/pqc-instant-payments-lab/internal/payments"
	"github.com/narditech/pqc-instant-payments-lab/internal/qkd"
)

const (
	DebtorID   = "SAE-DEBTOR"
	CreditorID = "SAE-CREDITOR"
)

// Lab is a self-contained in-process deployment: two identities, a KMS simulator,
// a key source, and a settlement processor.
type Lab struct {
	Debtor    *crypto.Identity
	Creditor  *crypto.Identity
	DebtorPub *crypto.PublicIdentity
	CredPub   *crypto.PublicIdentity
	KMS       *qkd.Simulator
	Client    *qkd.Client
	Source    *qkd.Source
	Processor *payments.Processor
	Telemetry *qkd.Telemetry
}

// Options configure the local KMS for one scenario.
type Options struct {
	InitialKeys   int
	MaxKeyCount   int
	KeysPerSec    float64
	Batch         int
	KMSTimeout    time.Duration
	ResponseDelay time.Duration
	OpenBalance   int64
	// AllowClassical lets the classical baseline settle. See payments.Processor.
	AllowClassical bool
}

// Start builds identities, starts the simulator, and wires the processor.
func Start(opts Options) (*Lab, error) {
	if opts.MaxKeyCount == 0 {
		opts.MaxKeyCount = 4096
	}
	if opts.Batch == 0 {
		opts.Batch = 8
	}
	if opts.KMSTimeout == 0 {
		opts.KMSTimeout = 250 * time.Millisecond
	}
	if opts.OpenBalance == 0 {
		opts.OpenBalance = 1_000_000_000
	}

	debtor, err := crypto.GenerateIdentity(DebtorID)
	if err != nil {
		return nil, err
	}
	creditor, err := crypto.GenerateIdentity(CreditorID)
	if err != nil {
		return nil, err
	}
	dPub, err := debtor.Public()
	if err != nil {
		return nil, err
	}
	cPub, err := creditor.Public()
	if err != nil {
		return nil, err
	}

	kms := qkd.NewSimulator(qkd.SimulatorConfig{
		MasterSAEID:   DebtorID,
		SlaveSAEID:    CreditorID,
		InitialKeys:   opts.InitialKeys,
		MaxKeyCount:   opts.MaxKeyCount,
		KeysPerSec:    opts.KeysPerSec,
		ResponseDelay: opts.ResponseDelay,
	})
	if err := kms.Start("127.0.0.1:0"); err != nil {
		return nil, err
	}

	client := qkd.NewClient(kms.URL(), DebtorID, opts.KMSTimeout)
	src := qkd.NewSource(client, CreditorID, DebtorID, opts.Batch)
	dir := map[string]*crypto.PublicIdentity{
		DebtorID:   dPub,
		CreditorID: cPub,
	}
	proc := payments.NewProcessor(creditor, dir, src)
	proc.AllowClassical = opts.AllowClassical
	proc.Credit(DebtorID, opts.OpenBalance)
	proc.Credit(CreditorID, 0)

	return &Lab{
		Debtor:    debtor,
		Creditor:  creditor,
		DebtorPub: dPub,
		CredPub:   cPub,
		KMS:       kms,
		Client:    client,
		Source:    src,
		Processor: proc,
		Telemetry: &qkd.Telemetry{},
	}, nil
}

// Close stops the KMS simulator.
func (l *Lab) Close() {
	if l != nil && l.KMS != nil {
		_ = l.KMS.Close()
	}
}

// Pay seals and settles one instruction. Latency covers seal + open + settle.
func (l *Lab) Pay(ctx context.Context, mode crypto.Mode, seq int) (payments.Settlement, *crypto.Envelope, string, time.Duration, error) {
	inst := payments.Instruction{
		EndToEndID:     fmt.Sprintf("E2E-%s-%08d", mode, seq),
		IdempotencyKey: fmt.Sprintf("IDEM-%s-%08d", mode, seq),
		AmountMinor:    1,
		Currency:       "BRL",
		DebtorKey:      DebtorID,
		CreditorKey:    CreditorID,
		Timestamp:      time.Now().UTC(),
	}
	start := time.Now()
	env, path, err := payments.Seal(ctx, mode, l.Debtor, l.CredPub, inst, l.Source, l.Telemetry)
	if err != nil {
		return payments.Settlement{}, nil, path, time.Since(start), err
	}
	st, err := l.Processor.Process(ctx, env)
	return st, env, path, time.Since(start), err
}

// Sample is one measured scenario.
type Sample struct {
	Name       string
	Mode       crypto.Mode
	Count      int
	OK         int
	Failed     int
	P50        time.Duration
	P95        time.Duration
	P99        time.Duration
	Throughput float64
	WireBytes  int
	WireMin    int
	WireMax    int
	Telemetry  qkd.Snapshot
	Elapsed    time.Duration
}

// RunBurst sends n sequential payments and records latency percentiles.
func (l *Lab) RunBurst(ctx context.Context, name string, mode crypto.Mode, n, warmup int) (Sample, error) {
	for i := 0; i < warmup; i++ {
		if _, _, _, _, err := l.Pay(ctx, mode, -1-i); err != nil {
			return Sample{}, fmt.Errorf("%s warmup: %w", name, err)
		}
	}
	lat := make([]time.Duration, 0, n)
	ok, failed, wire, wireMin, wireMax := 0, 0, 0, 0, 0
	start := time.Now()
	for i := 0; i < n; i++ {
		st, env, _, d, err := l.Pay(ctx, mode, i+1)
		if err != nil {
			failed++
			continue
		}
		if st.Replayed {
			failed++
			continue
		}
		ok++
		lat = append(lat, d)
		if env != nil {
			wire = env.WireSize()
			if wireMin == 0 || wire < wireMin {
				wireMin = wire
			}
			if wire > wireMax {
				wireMax = wire
			}
		}
	}
	elapsed := time.Since(start)
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	s := Sample{
		Name:      name,
		Mode:      mode,
		Count:     n,
		OK:        ok,
		Failed:    failed,
		WireBytes: wireMax,
		WireMin:   wireMin,
		WireMax:   wireMax,
		Telemetry: l.Telemetry.Snapshot(),
		Elapsed:   elapsed,
	}
	if len(lat) > 0 {
		s.P50 = percentile(lat, 50)
		s.P95 = percentile(lat, 95)
		s.P99 = percentile(lat, 99)
	}
	if elapsed > 0 {
		s.Throughput = float64(ok) / elapsed.Seconds()
	}
	return s, nil
}

func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	rank := int(math.Ceil((p/100)*float64(len(sorted)))) - 1
	if rank < 0 {
		rank = 0
	}
	if rank >= len(sorted) {
		rank = len(sorted) - 1
	}
	return sorted[rank]
}

// FormatTable prints a comparison table for the four lab scenarios.
func FormatTable(samples []Sample) string {
	out := fmt.Sprintf("%-28s %6s %6s %10s %10s %10s %10s %8s %8s %8s %8s\n",
		"scenario", "ok", "fail", "p50", "p95", "p99", "tx/s", "wire_B", "hybrid", "exh", "err")
	for _, s := range samples {
		out += fmt.Sprintf("%-28s %6d %6d %10s %10s %10s %10.1f %8d %8d %8d %8d\n",
			s.Name, s.OK, s.Failed,
			s.P50.Round(time.Microsecond),
			s.P95.Round(time.Microsecond),
			s.P99.Round(time.Microsecond),
			s.Throughput, s.WireMax,
			s.Telemetry.QKDHybridUsed,
			s.Telemetry.PQCFallbackExhausted,
			s.Telemetry.PQCFallbackError,
		)
	}
	return out
}
