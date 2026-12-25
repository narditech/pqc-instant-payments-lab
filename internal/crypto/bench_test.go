package crypto

import (
	"bytes"
	"testing"
)

func BenchmarkSealOpenClassical(b *testing.B) {
	benchmarkSealOpen(b, ModeClassical, nil)
}

func BenchmarkSealOpenPQC(b *testing.B) {
	benchmarkSealOpen(b, ModePQC, nil)
}

func BenchmarkSealOpenHybrid(b *testing.B) {
	qkd := &QKDMaterial{KeyID: "550e8400-e29b-41d4-a716-446655440000", Key: bytes.Repeat([]byte{0x11}, 32)}
	benchmarkSealOpen(b, ModeHybrid, qkd)
}

func benchmarkSealOpen(b *testing.B, mode Mode, qkd *QKDMaterial) {
	sender, err := GenerateIdentity("SAE-DEBTOR")
	if err != nil {
		b.Fatal(err)
	}
	recip, err := GenerateIdentity("SAE-CREDITOR")
	if err != nil {
		b.Fatal(err)
	}
	senderPub, err := sender.Public()
	if err != nil {
		b.Fatal(err)
	}
	recipPub, err := recip.Public()
	if err != nil {
		b.Fatal(err)
	}
	plain := []byte(`{"end_to_end_id":"E2E-BENCH-0001","amount_minor":100,"currency":"BRL"}`)
	var key []byte
	if qkd != nil {
		key = qkd.Key
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		env, err := Seal(mode, sender, recipPub, plain, qkd)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := Open(recip, senderPub, env, key); err != nil {
			b.Fatal(err)
		}
	}
}
