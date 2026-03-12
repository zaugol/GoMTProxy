package proxy

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
)

func newAESCTR(key []byte, iv []byte) cipher.Stream {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	return cipher.NewCTR(block, iv)
}

func deriveKeyWithSecret(headerKey []byte, secret []byte) [32]byte {
	combined := make([]byte, len(headerKey)+len(secret))
	copy(combined, headerKey)
	copy(combined[len(headerKey):], secret)
	return sha256.Sum256(combined)
}
