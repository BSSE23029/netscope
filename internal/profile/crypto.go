package profile

import (
	"crypto/aes"
	"encoding/base64"
	"errors"
)

// adjustKey mirrors backend Services/SysFunctions/Encryption/aes.js: the key string's
// UTF-8 bytes are truncated to 32 or right-padded with '0' (0x30) to 32. AES-256.
func adjustKey(key string) []byte {
	b := []byte(key)
	const n = 32
	if len(b) > n {
		return b[:n]
	}
	for len(b) < n {
		b = append(b, '0')
	}
	return b
}

// decryptECB reverses CryptoJS AES-ECB + PKCS7 with a raw (WordArray) key: base64
// ciphertext -> AES-256-ECB block-by-block decrypt -> PKCS7 unpad. No salt/IV, because
// the JS side passes a WordArray key (not a passphrase), so there is no "Salted__" header.
func decryptECB(b64Cipher, key string) ([]byte, error) {
	ct, err := base64.StdEncoding.DecodeString(b64Cipher)
	if err != nil {
		return nil, err
	}
	if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil, errors.New("ciphertext not a multiple of AES block size")
	}
	block, err := aes.NewCipher(adjustKey(key))
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(ct))
	for i := 0; i < len(ct); i += aes.BlockSize {
		block.Decrypt(out[i:i+aes.BlockSize], ct[i:i+aes.BlockSize])
	}
	return pkcs7Unpad(out)
}

// encryptECB mirrors CryptoJS AES-ECB + PKCS7 with a raw key: PKCS7-pad -> AES-256-ECB
// per block -> base64. Used only by cmd/replay to re-wrap a (possibly mutated) payload
// with the real keys, demonstrating ECB's lack of integrity/replay protection.
func encryptECB(plain []byte, key string) (string, error) {
	block, err := aes.NewCipher(adjustKey(key))
	if err != nil {
		return "", err
	}
	pt := pkcs7Pad(plain, aes.BlockSize)
	out := make([]byte, len(pt))
	for i := 0; i < len(pt); i += aes.BlockSize {
		block.Encrypt(out[i:i+aes.BlockSize], pt[i:i+aes.BlockSize])
	}
	return base64.StdEncoding.EncodeToString(out), nil
}

func pkcs7Pad(b []byte, size int) []byte {
	pad := size - len(b)%size
	out := make([]byte, len(b)+pad)
	copy(out, b)
	for i := len(b); i < len(out); i++ {
		out[i] = byte(pad)
	}
	return out
}

func pkcs7Unpad(b []byte) ([]byte, error) {
	if len(b) == 0 {
		return nil, errors.New("empty plaintext")
	}
	pad := int(b[len(b)-1])
	if pad == 0 || pad > aes.BlockSize || pad > len(b) {
		return nil, errors.New("invalid PKCS7 padding")
	}
	for _, c := range b[len(b)-pad:] {
		if int(c) != pad {
			return nil, errors.New("invalid PKCS7 padding bytes")
		}
	}
	return b[:len(b)-pad], nil
}

// DecryptForReplay exposes the ECB decrypt for cmd/replay (decrypting the response of a
// crafted request). Kept small and explicit rather than exporting the whole profile.
func DecryptForReplay(b64Cipher, key string) ([]byte, error) { return decryptECB(b64Cipher, key) }

// ecbRepeatedBlocks returns the count of duplicated 16-byte ciphertext blocks in the
// base64 payload — the tell-tale ECB weakness. Used by the ecb analyzer.
func ecbRepeatedBlocks(b64Cipher string) (total, repeated int) {
	ct, err := base64.StdEncoding.DecodeString(b64Cipher)
	if err != nil || len(ct)%aes.BlockSize != 0 {
		return 0, 0
	}
	seen := map[string]int{}
	for i := 0; i+aes.BlockSize <= len(ct); i += aes.BlockSize {
		seen[string(ct[i:i+aes.BlockSize])]++
		total++
	}
	for _, c := range seen {
		if c > 1 {
			repeated += c - 1
		}
	}
	return total, repeated
}
