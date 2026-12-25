package crypto

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Identity holds the private keys of one payment participant.
type Identity struct {
	ID string

	X25519    *ecdh.PrivateKey
	Ed25519   ed25519.PrivateKey
	Ed25519PK ed25519.PublicKey

	MLKEMSK *mlkem768.PrivateKey
	MLKEMPK *mlkem768.PublicKey

	MLDSASK *mldsa65.PrivateKey
	MLDSAPK *mldsa65.PublicKey
}

// PublicIdentity is the published half of an Identity.
type PublicIdentity struct {
	ID        string
	X25519    *ecdh.PublicKey
	Ed25519   ed25519.PublicKey
	MLKEMPK   *mlkem768.PublicKey
	MLDSAPK   *mldsa65.PublicKey
	MLKEMRaw  []byte
	MLDSARaw  []byte
	X25519Raw []byte
}

// GenerateIdentity creates a fresh classical + PQC key set.
func GenerateIdentity(id string) (*Identity, error) {
	if id == "" {
		return nil, fmt.Errorf("identity id is required")
	}
	xsk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("x25519: %w", err)
	}
	edPK, edSK, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ed25519: %w", err)
	}
	kemPK, kemSK, err := mlkem768.GenerateKeyPair(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ml-kem-768: %w", err)
	}
	dsaPK, dsaSK, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ml-dsa-65: %w", err)
	}
	return &Identity{
		ID:        id,
		X25519:    xsk,
		Ed25519:   edSK,
		Ed25519PK: edPK,
		MLKEMSK:   kemSK,
		MLKEMPK:   kemPK,
		MLDSASK:   dsaSK,
		MLDSAPK:   dsaPK,
	}, nil
}

// Public returns the publishable keys.
func (id *Identity) Public() (*PublicIdentity, error) {
	kemRaw, err := id.MLKEMPK.MarshalBinary()
	if err != nil {
		return nil, err
	}
	dsaRaw, err := id.MLDSAPK.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return &PublicIdentity{
		ID:        id.ID,
		X25519:    id.X25519.PublicKey(),
		Ed25519:   id.Ed25519PK,
		MLKEMPK:   id.MLKEMPK,
		MLDSAPK:   id.MLDSAPK,
		MLKEMRaw:  kemRaw,
		MLDSARaw:  dsaRaw,
		X25519Raw: id.X25519.PublicKey().Bytes(),
	}, nil
}

// ParseMLKEMPublic unpacks an ML-KEM-768 public key.
func ParseMLKEMPublic(raw []byte) (*mlkem768.PublicKey, error) {
	if len(raw) != mlkem768.PublicKeySize {
		return nil, fmt.Errorf("ml-kem-768 public key: got %d bytes, want %d", len(raw), mlkem768.PublicKeySize)
	}
	pk := new(mlkem768.PublicKey)
	if err := pk.Unpack(raw); err != nil {
		return nil, fmt.Errorf("ml-kem-768 public key: %w", err)
	}
	return pk, nil
}

// ParseMLDSAPublic unpacks an ML-DSA-65 public key.
func ParseMLDSAPublic(raw []byte) (*mldsa65.PublicKey, error) {
	pk := new(mldsa65.PublicKey)
	if err := pk.UnmarshalBinary(raw); err != nil {
		return nil, fmt.Errorf("ml-dsa-65 public key: %w", err)
	}
	return pk, nil
}
