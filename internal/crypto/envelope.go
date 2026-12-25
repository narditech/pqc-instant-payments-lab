package crypto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Envelope is the wire object that carries one sealed payment instruction.
// Binary fields are encoded as standard base64 when marshaled to JSON.
type Envelope struct {
	Version     int    `json:"v"`
	Mode        Mode   `json:"mode"`
	SenderID    string `json:"sender_id"`
	RecipientID string `json:"recipient_id"`

	X25519Eph []byte `json:"x25519_eph,omitempty"`
	MLKEMCT   []byte `json:"mlkem_ct,omitempty"`
	QKDKeyID  string `json:"qkd_key_id,omitempty"`

	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`

	Ed25519Sig []byte `json:"ed25519_sig,omitempty"`
	MLDSASig   []byte `json:"mldsa_sig,omitempty"`
}

// QKDMaterial is one ETSI GS QKD 014 key delivered to the sealer.
type QKDMaterial struct {
	KeyID string
	Key   []byte
}

// MarshalJSONBytes returns the JSON encoding used as the lab wire format.
func (e *Envelope) MarshalJSONBytes() ([]byte, error) {
	return json.Marshal(e)
}

// WireSize is the JSON envelope length in bytes.
func (e *Envelope) WireSize() int {
	b, err := e.MarshalJSONBytes()
	if err != nil {
		return 0
	}
	return len(b)
}

func (e *Envelope) aad() []byte {
	var buf []byte
	var ver [4]byte
	binary.BigEndian.PutUint32(ver[:], uint32(e.Version))
	buf = append(buf, ver[:]...)
	buf = appendLenPrefixed(buf, []byte(e.Mode))
	buf = appendLenPrefixed(buf, []byte(e.SenderID))
	buf = appendLenPrefixed(buf, []byte(e.RecipientID))
	buf = appendLenPrefixed(buf, e.X25519Eph)
	buf = appendLenPrefixed(buf, e.MLKEMCT)
	buf = appendLenPrefixed(buf, []byte(e.QKDKeyID))
	return buf
}

func (e *Envelope) signedBytes() []byte {
	return concat(e.aad(), e.Nonce, e.Ciphertext)
}

func appendLenPrefixed(dst, field []byte) []byte {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(field)))
	dst = append(dst, n[:]...)
	return append(dst, field...)
}

func signEnvelope(id *Identity, env *Envelope) error {
	msg := env.signedBytes()
	switch env.Mode {
	case ModeClassical:
		env.Ed25519Sig = ed25519.Sign(id.Ed25519, msg)
	case ModePQC:
		sig := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(id.MLDSASK, msg, nil, false, sig); err != nil {
			return fmt.Errorf("ml-dsa-65 sign: %w", err)
		}
		env.MLDSASig = sig
	case ModeHybrid:
		env.Ed25519Sig = ed25519.Sign(id.Ed25519, msg)
		sig := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(id.MLDSASK, msg, nil, false, sig); err != nil {
			return fmt.Errorf("ml-dsa-65 sign: %w", err)
		}
		env.MLDSASig = sig
	default:
		return fmt.Errorf("unknown mode %q", env.Mode)
	}
	return nil
}

func verifyEnvelope(sender *PublicIdentity, env *Envelope) error {
	msg := env.signedBytes()
	switch env.Mode {
	case ModeClassical:
		if len(env.Ed25519Sig) != ed25519.SignatureSize {
			return fmt.Errorf("ed25519 signature length %d", len(env.Ed25519Sig))
		}
		if !ed25519.Verify(sender.Ed25519, msg, env.Ed25519Sig) {
			return fmt.Errorf("ed25519 signature rejected")
		}
	case ModePQC:
		if len(env.MLDSASig) != mldsa65.SignatureSize {
			return fmt.Errorf("ml-dsa-65 signature length %d", len(env.MLDSASig))
		}
		if !mldsa65.Verify(sender.MLDSAPK, msg, nil, env.MLDSASig) {
			return fmt.Errorf("ml-dsa-65 signature rejected")
		}
	case ModeHybrid:
		if len(env.Ed25519Sig) != ed25519.SignatureSize {
			return fmt.Errorf("ed25519 signature length %d", len(env.Ed25519Sig))
		}
		if !ed25519.Verify(sender.Ed25519, msg, env.Ed25519Sig) {
			return fmt.Errorf("ed25519 signature rejected")
		}
		if len(env.MLDSASig) != mldsa65.SignatureSize {
			return fmt.Errorf("ml-dsa-65 signature length %d", len(env.MLDSASig))
		}
		if !mldsa65.Verify(sender.MLDSAPK, msg, nil, env.MLDSASig) {
			return fmt.Errorf("ml-dsa-65 signature rejected")
		}
	default:
		return fmt.Errorf("unknown mode %q", env.Mode)
	}
	return nil
}

// Seal encrypts plaintext for recipient and signs the envelope as sender.
// Hybrid mode requires qkd; pass nil only for classical and PQC.
func Seal(mode Mode, sender *Identity, recipient *PublicIdentity, plaintext []byte, qkd *QKDMaterial) (*Envelope, error) {
	if sender == nil || recipient == nil {
		return nil, fmt.Errorf("sender and recipient are required")
	}
	if len(plaintext) == 0 {
		return nil, fmt.Errorf("plaintext is empty")
	}
	env := &Envelope{
		Version:     envelopeVersion,
		Mode:        mode,
		SenderID:    sender.ID,
		RecipientID: recipient.ID,
	}
	var key []byte
	var err error
	switch mode {
	case ModeClassical:
		key, err = sealClassical(sender, recipient, env)
	case ModePQC:
		key, err = sealPQC(recipient, env)
	case ModeHybrid:
		key, err = sealHybrid(sender, recipient, env, qkd)
	default:
		return nil, fmt.Errorf("unknown mode %q", mode)
	}
	if err != nil {
		return nil, err
	}
	nonce, ct, err := sealAESGCM(key, plaintext, env.aad())
	if err != nil {
		return nil, err
	}
	env.Nonce = nonce
	env.Ciphertext = ct
	if err := signEnvelope(sender, env); err != nil {
		return nil, err
	}
	return env, nil
}

// Digest identifies one exact envelope, signatures included.
func (e *Envelope) Digest() [sha256.Size]byte {
	buf := e.aad()
	for _, field := range [][]byte{e.Nonce, e.Ciphertext, e.Ed25519Sig, e.MLDSASig} {
		buf = appendLenPrefixed(buf, field)
	}
	return sha256.Sum256(buf)
}

// Open verifies signatures, recovers the AES key, and decrypts the envelope.
// Hybrid envelopes that carry a QKD key ID require the matching QKD key bytes.
func Open(recipient *Identity, sender *PublicIdentity, env *Envelope, qkdKey []byte) ([]byte, error) {
	return OpenWith(recipient, sender, env, func(string) ([]byte, error) { return qkdKey, nil })
}

// OpenWith is Open with the QKD key fetched on demand. fetch runs only for a
// hybrid envelope whose signatures verified: a KME delivers each key once, so
// an unauthenticated message must not be able to use one up.
func OpenWith(recipient *Identity, sender *PublicIdentity, env *Envelope, fetch func(keyID string) ([]byte, error)) ([]byte, error) {
	if recipient == nil || sender == nil || env == nil {
		return nil, fmt.Errorf("recipient, sender, and envelope are required")
	}
	if env.Version != envelopeVersion {
		return nil, fmt.Errorf("unsupported envelope version %d", env.Version)
	}
	if env.RecipientID != recipient.ID {
		return nil, fmt.Errorf("envelope recipient %q does not match %q", env.RecipientID, recipient.ID)
	}
	if env.SenderID != sender.ID {
		return nil, fmt.Errorf("envelope sender %q does not match %q", env.SenderID, sender.ID)
	}
	if err := verifyEnvelope(sender, env); err != nil {
		return nil, err
	}
	var key []byte
	var err error
	switch env.Mode {
	case ModeClassical:
		key, err = openClassical(recipient, sender, env)
	case ModePQC:
		key, err = openPQC(recipient, env)
	case ModeHybrid:
		var qkdKey []byte
		if qkdKey, err = fetch(env.QKDKeyID); err != nil {
			return nil, err
		}
		key, err = openHybrid(recipient, sender, env, qkdKey)
	default:
		return nil, fmt.Errorf("unknown mode %q", env.Mode)
	}
	if err != nil {
		return nil, err
	}
	return openAESGCM(key, env.Nonce, env.Ciphertext, env.aad())
}
