package payments

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/narditech/pqc-instant-payments-lab/internal/crypto"
	"github.com/narditech/pqc-instant-payments-lab/internal/qkd"
)

func BenchmarkProcessClassical(b *testing.B) { benchmarkProcess(b, crypto.ModeClassical, 8) }
func BenchmarkProcessPQC(b *testing.B)       { benchmarkProcess(b, crypto.ModePQC, 8) }
func BenchmarkProcessHybrid(b *testing.B)    { benchmarkProcess(b, crypto.ModeHybrid, 4096) }

func benchmarkProcess(b *testing.B, mode crypto.Mode, keys int) {
	debtor, err := crypto.GenerateIdentity("SAE-DEBTOR")
	if err != nil {
		b.Fatal(err)
	}
	creditor, err := crypto.GenerateIdentity("SAE-CREDITOR")
	if err != nil {
		b.Fatal(err)
	}
	dPub, _ := debtor.Public()
	cPub, _ := creditor.Public()
	kms := qkd.NewSimulator(qkd.SimulatorConfig{
		MasterSAEID: "SAE-DEBTOR",
		SlaveSAEID:  "SAE-CREDITOR",
		InitialKeys: keys,
		MaxKeyCount: keys + 16,
		KeysPerSec:  1000,
	})
	if err := kms.Start("127.0.0.1:0"); err != nil {
		b.Fatal(err)
	}
	defer kms.Close()
	src := qkd.NewSource(qkd.NewClient(kms.URL(), "SAE-DEBTOR", time.Second), "SAE-CREDITOR", "SAE-DEBTOR", 16)
	proc := NewProcessor(creditor, map[string]*crypto.PublicIdentity{
		"SAE-DEBTOR":   dPub,
		"SAE-CREDITOR": cPub,
	}, src)
	proc.AllowClassical = true
	proc.Credit("SAE-DEBTOR", int64(b.N)+10)
	tel := &qkd.Telemetry{}
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		inst := Instruction{
			EndToEndID:     fmt.Sprintf("E2E-BENCH-%08d", i),
			IdempotencyKey: fmt.Sprintf("IDEM-BENCH-%08d", i),
			AmountMinor:    1,
			Currency:       "BRL",
			DebtorKey:      "SAE-DEBTOR",
			CreditorKey:    "SAE-CREDITOR",
			Timestamp:      time.Now().UTC(),
		}
		env, _, err := Seal(ctx, mode, debtor, cPub, inst, src, tel)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := proc.Process(ctx, env); err != nil {
			b.Fatal(err)
		}
	}
}
