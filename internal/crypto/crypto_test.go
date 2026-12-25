package crypto

import (
	"bytes"
	"testing"
)

func identities(t *testing.T) (*Identity, *PublicIdentity, *Identity, *PublicIdentity) {
	t.Helper()
	a, err := GenerateIdentity("SAE-DEBTOR")
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateIdentity("SAE-CREDITOR")
	if err != nil {
		t.Fatal(err)
	}
	ap, err := a.Public()
	if err != nil {
		t.Fatal(err)
	}
	bp, err := b.Public()
	if err != nil {
		t.Fatal(err)
	}
	return a, ap, b, bp
}

func TestRoundTripAllModes(t *testing.T) {
	sender, _, recip, recipPub := identities(t)
	plain := []byte(`{"end_to_end_id":"E2E-TEST-0001","amount_minor":1234}`)
	qkd := &QKDMaterial{KeyID: "550e8400-e29b-41d4-a716-446655440000", Key: bytes.Repeat([]byte{0x42}, 32)}

	cases := []struct {
		mode Mode
		qkd  *QKDMaterial
	}{
		{ModeClassical, nil},
		{ModePQC, nil},
		{ModeHybrid, qkd},
	}
	for _, tc := range cases {
		t.Run(string(tc.mode), func(t *testing.T) {
			env, err := Seal(tc.mode, sender, recipPub, plain, tc.qkd)
			if err != nil {
				t.Fatal(err)
			}
			var key []byte
			if tc.qkd != nil {
				key = tc.qkd.Key
			}
			got, err := Open(recip, mustPub(t, sender), env, key)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, plain) {
				t.Fatalf("plaintext mismatch")
			}
		})
	}
}

func mustPub(t *testing.T, id *Identity) *PublicIdentity {
	t.Helper()
	p, err := id.Public()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTamperedCiphertextRejected(t *testing.T) {
	sender, senderPub, recip, recipPub := identities(t)
	plain := []byte("payment-bytes")
	qkd := &QKDMaterial{KeyID: "k1-aaaaaa", Key: bytes.Repeat([]byte{7}, 32)}
	for _, mode := range []Mode{ModeClassical, ModePQC, ModeHybrid} {
		var mat *QKDMaterial
		if mode == ModeHybrid {
			mat = qkd
		}
		env, err := Seal(mode, sender, recipPub, plain, mat)
		if err != nil {
			t.Fatal(err)
		}
		env.Ciphertext[0] ^= 0xff
		var key []byte
		if mat != nil {
			key = mat.Key
		}
		if _, err := Open(recip, senderPub, env, key); err == nil {
			t.Fatalf("%s: tampered ciphertext accepted", mode)
		}
	}
}

func TestTamperedSignatureRejected(t *testing.T) {
	sender, senderPub, recip, recipPub := identities(t)
	plain := []byte("payment-bytes")
	qkd := &QKDMaterial{KeyID: "k1-bbbbbb", Key: bytes.Repeat([]byte{9}, 32)}

	env, err := Seal(ModeClassical, sender, recipPub, plain, nil)
	if err != nil {
		t.Fatal(err)
	}
	env.Ed25519Sig[0] ^= 0xff
	if _, err := Open(recip, senderPub, env, nil); err == nil {
		t.Fatal("classical tampered signature accepted")
	}

	env, err = Seal(ModePQC, sender, recipPub, plain, nil)
	if err != nil {
		t.Fatal(err)
	}
	env.MLDSASig[0] ^= 0xff
	if _, err := Open(recip, senderPub, env, nil); err == nil {
		t.Fatal("pqc tampered signature accepted")
	}

	env, err = Seal(ModeHybrid, sender, recipPub, plain, qkd)
	if err != nil {
		t.Fatal(err)
	}
	env.MLDSASig[1] ^= 0xff
	if _, err := Open(recip, senderPub, env, qkd.Key); err == nil {
		t.Fatal("hybrid tampered ml-dsa signature accepted")
	}

	env, err = Seal(ModeHybrid, sender, recipPub, plain, qkd)
	if err != nil {
		t.Fatal(err)
	}
	env.Ed25519Sig[1] ^= 0xff
	if _, err := Open(recip, senderPub, env, qkd.Key); err == nil {
		t.Fatal("hybrid tampered ed25519 signature accepted")
	}
}

func TestWrongRecipientRejected(t *testing.T) {
	sender, senderPub, _, recipPub := identities(t)
	other, err := GenerateIdentity("SAE-OTHER01")
	if err != nil {
		t.Fatal(err)
	}
	env, err := Seal(ModePQC, sender, recipPub, []byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(other, senderPub, env, nil); err == nil {
		t.Fatal("wrong recipient accepted")
	}
}

func TestHybridRequiresQKD(t *testing.T) {
	sender, _, _, recipPub := identities(t)
	if _, err := Seal(ModeHybrid, sender, recipPub, []byte("x"), nil); err == nil {
		t.Fatal("hybrid seal without QKD material succeeded")
	}
}
