package crypto

import (
	"fmt"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
)

func sealPQC(recipient *PublicIdentity, env *Envelope) ([]byte, error) {
	if recipient.MLKEMPK == nil {
		return nil, fmt.Errorf("recipient has no ML-KEM-768 public key")
	}
	ct := make([]byte, mlkem768.CiphertextSize)
	ss := make([]byte, mlkem768.SharedKeySize)
	recipient.MLKEMPK.EncapsulateTo(ct, ss, nil)
	env.MLKEMCT = ct
	salt := concat(ct, recipient.MLKEMRaw, []byte(recipient.ID))
	return deriveAESKey(ss, salt, hkdfInfoPQC)
}

func openPQC(recipient *Identity, env *Envelope) ([]byte, error) {
	if len(env.MLKEMCT) != mlkem768.CiphertextSize {
		return nil, fmt.Errorf("ml-kem-768 ciphertext length %d", len(env.MLKEMCT))
	}
	ss := make([]byte, mlkem768.SharedKeySize)
	recipient.MLKEMSK.DecapsulateTo(ss, env.MLKEMCT)
	kemRaw, err := recipient.MLKEMPK.MarshalBinary()
	if err != nil {
		return nil, err
	}
	salt := concat(env.MLKEMCT, kemRaw, []byte(recipient.ID))
	return deriveAESKey(ss, salt, hkdfInfoPQC)
}
