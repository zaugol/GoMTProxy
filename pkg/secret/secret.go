package secret

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
)

type Type int

const (
	TypeDD      Type = iota // 0xdd prefix - padded intermediate
	TypeFakeTLS             // 0xee prefix - fake TLS with domain
)

type Secret struct {
	Type   Type
	Raw    [16]byte // 16-byte core secret
	Domain string   // SNI domain for fake TLS
}

func Parse(hexSecret string) (Secret, error) {
	b, err := hex.DecodeString(hexSecret)
	if err != nil {
		return Secret{}, fmt.Errorf("invalid hex: %w", err)
	}

	var s Secret
	switch {
	case len(b) >= 17 && b[0] == 0xee:
		s.Type = TypeFakeTLS
		copy(s.Raw[:], b[1:17])
		s.Domain = string(b[17:])
	case len(b) == 17 && b[0] == 0xdd:
		s.Type = TypeDD
		copy(s.Raw[:], b[1:17])
	case len(b) == 16:
		s.Type = TypeDD
		copy(s.Raw[:], b)
	default:
		return Secret{}, errors.New("invalid secret length")
	}
	return s, nil
}

func Generate(domain string) (Secret, string) {
	var s Secret
	_, _ = rand.Read(s.Raw[:])

	if domain != "" {
		s.Type = TypeFakeTLS
		s.Domain = domain
		raw := append([]byte{0xee}, s.Raw[:]...)
		raw = append(raw, []byte(domain)...)
		return s, hex.EncodeToString(raw)
	}

	s.Type = TypeDD
	raw := append([]byte{0xdd}, s.Raw[:]...)
	return s, hex.EncodeToString(raw)
}

func (s Secret) Hex() string {
	switch s.Type {
	case TypeFakeTLS:
		raw := append([]byte{0xee}, s.Raw[:]...)
		raw = append(raw, []byte(s.Domain)...)
		return hex.EncodeToString(raw)
	default:
		raw := append([]byte{0xdd}, s.Raw[:]...)
		return hex.EncodeToString(raw)
	}
}
