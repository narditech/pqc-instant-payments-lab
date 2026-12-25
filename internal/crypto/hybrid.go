package crypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"fmt"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
)

func sealHybrid(sender *Identity, recipient *PublicIdentity, env *Envelope, qkd *QKDMaterial) ([]byte, error) {
	if recipient.X25519 == nil || recipient.MLKEMPK == nil {
		return nil, fmt.Errorf("hybrid recipient needs X25519 and ML-KEM-768 public keys")
	}
	if qkd == nil || qkd.KeyID == "" || len(qkd.Key) == 0 {
		return nil, fmt.Errorf("hybrid seal requires QKD key material")
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("x25519 ephemeral: %w", err)
	}
	xSS, err := eph.ECDH(recipient.X25519)
	if err != nil {
		return nil, fmt.Errorf("x25519: %w", err)
	}
	ct := make([]byte, mlkem768.CiphertextSize)
	mSS := make([]byte, mlkem768.SharedKeySize)
	recipient.MLKEMPK.EncapsulateTo(ct, mSS, nil)

	env.X25519Eph = eph.PublicKey().Bytes()
	env.MLKEMCT = ct
	env.QKDKeyID = qkd.KeyID

	ikm := concat(xSS, mSS, qkd.Key)
	salt := concat(env.X25519Eph, ct, []byte(qkd.KeyID), recipient.X25519.Bytes(), recipient.MLKEMRaw, []byte(sender.ID), []byte(recipient.ID))
	return deriveAESKey(ikm, salt, hkdfInfoHybrid)
}

func openHybrid(recipient *Identity, sender *PublicIdentity, env *Envelope, qkdKey []byte) ([]byte, error) {
	if env.QKDKeyID == "" {
		return nil, fmt.Errorf("hybrid envelope missing QKD key id")
	}
	if len(qkdKey) == 0 {
		return nil, fmt.Errorf("hybrid open requires QKD key material")
	}
	if len(env.X25519Eph) != 32 {
		return nil, fmt.Errorf("x25519 ephemeral public key length %d", len(env.X25519Eph))
	}
	if len(env.MLKEMCT) != mlkem768.CiphertextSize {
		return nil, fmt.Errorf("ml-kem-768 ciphertext length %d", len(env.MLKEMCT))
	}
	ephPub, err := ecdh.X25519().NewPublicKey(env.X25519Eph)
	if err != nil {
		return nil, fmt.Errorf("x25519 ephemeral: %w", err)
	}
	xSS, err := recipient.X25519.ECDH(ephPub)
	if err != nil {
		return nil, fmt.Errorf("x25519: %w", err)
	}
	mSS := make([]byte, mlkem768.SharedKeySize)
	recipient.MLKEMSK.DecapsulateTo(mSS, env.MLKEMCT)

	kemRaw, err := recipient.MLKEMPK.MarshalBinary()
	if err != nil {
		return nil, err
	}
	ikm := concat(xSS, mSS, qkdKey)
	salt := concat(env.X25519Eph, env.MLKEMCT, []byte(env.QKDKeyID), recipient.X25519.PublicKey().Bytes(), kemRaw, []byte(sender.ID), []byte(recipient.ID))
	return deriveAESKey(ikm, salt, hkdfInfoHybrid)
}
