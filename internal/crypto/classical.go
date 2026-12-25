package crypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
)

func sealClassical(sender *Identity, recipient *PublicIdentity, env *Envelope) ([]byte, error) {
	if recipient.X25519 == nil {
		return nil, fmt.Errorf("recipient has no X25519 public key")
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("x25519 ephemeral: %w", err)
	}
	ss, err := eph.ECDH(recipient.X25519)
	if err != nil {
		return nil, fmt.Errorf("x25519: %w", err)
	}
	env.X25519Eph = eph.PublicKey().Bytes()
	salt := concat(env.X25519Eph, recipient.X25519.Bytes(), []byte(sender.ID), []byte(recipient.ID))
	return deriveAESKey(ss, salt, hkdfInfoClassic)
}

func openClassical(recipient *Identity, sender *PublicIdentity, env *Envelope) ([]byte, error) {
	if len(env.X25519Eph) != 32 {
		return nil, fmt.Errorf("x25519 ephemeral public key length %d", len(env.X25519Eph))
	}
	ephPub, err := ecdh.X25519().NewPublicKey(env.X25519Eph)
	if err != nil {
		return nil, fmt.Errorf("x25519 ephemeral: %w", err)
	}
	ss, err := recipient.X25519.ECDH(ephPub)
	if err != nil {
		return nil, fmt.Errorf("x25519: %w", err)
	}
	salt := concat(env.X25519Eph, recipient.X25519.PublicKey().Bytes(), []byte(sender.ID), []byte(recipient.ID))
	return deriveAESKey(ss, salt, hkdfInfoClassic)
}
