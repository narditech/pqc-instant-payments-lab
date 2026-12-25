package crypto

import "fmt"

// Mode names the cryptographic suite used to seal a payment envelope.
type Mode string

const (
	// ModeClassical is X25519 + Ed25519 + AES-256-GCM.
	ModeClassical Mode = "classical"
	// ModePQC is ML-KEM-768 + ML-DSA-65 + AES-256-GCM.
	ModePQC Mode = "pqc"
	// ModeHybrid is X25519 + ML-KEM-768 + optional QKD key material,
	// dual Ed25519 and ML-DSA-65 signatures, and AES-256-GCM.
	ModeHybrid Mode = "hybrid"
)

// ParseMode accepts the three suite names used by the lab.
func ParseMode(s string) (Mode, error) {
	switch Mode(s) {
	case ModeClassical, ModePQC, ModeHybrid:
		return Mode(s), nil
	default:
		return "", fmt.Errorf("unknown mode %q", s)
	}
}

const (
	envelopeVersion = 1
	aesKeySize      = 32
	gcmNonceSize    = 12
	hkdfInfoClassic = "pqc-instant-payments-lab/v1/classical"
	hkdfInfoPQC     = "pqc-instant-payments-lab/v1/pqc"
	hkdfInfoHybrid  = "pqc-instant-payments-lab/v1/hybrid"
)
