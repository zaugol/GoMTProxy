package proxy

import (
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"io"
	"net"
)

// obfuscatedConn wraps a net.Conn with AES-CTR encryption/decryption.
type obfuscatedConn struct {
	net.Conn
	enc cipher.Stream
	dec cipher.Stream
}

func (c *obfuscatedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.dec.XORKeyStream(b[:n], b[:n])
	}
	return n, err
}

func (c *obfuscatedConn) Write(b []byte) (int, error) {
	buf := make([]byte, len(b))
	c.enc.XORKeyStream(buf, b)
	return c.Conn.Write(buf)
}

// handleObfuscated2 performs the incoming obfuscated2 handshake.
// It reads the 64-byte header, derives keys, and returns the wrapped connection and target DC ID.
// If secret is nil, keys are derived without secret mixing (used inside fake TLS).
func handleObfuscated2(conn io.Reader, rawConn net.Conn, secret []byte) (*obfuscatedConn, int, error) {
	header := make([]byte, 64)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, 0, err
	}

	slog.Debug("obfuscated2 header",
		"header_hex", hex.EncodeToString(header),
		"has_secret", secret != nil)

	// Reverse copy for encryption direction
	reversed := make([]byte, 64)
	for i := 0; i < 64; i++ {
		reversed[i] = header[63-i]
	}

	// Derive decryption key/iv (client->proxy)
	var decKey [32]byte
	if secret != nil {
		decKey = deriveKeyWithSecret(header[8:40], secret)
	} else {
		copy(decKey[:], header[8:40])
	}
	decIV := make([]byte, 16)
	copy(decIV, header[40:56])
	dec := newAESCTR(decKey[:], decIV)

	slog.Debug("obfuscated2 keys",
		"decKey", hex.EncodeToString(decKey[:]),
		"decIV", hex.EncodeToString(decIV),
		"tail_encrypted", hex.EncodeToString(header[56:64]))

	// Derive encryption key/iv (proxy->client)
	var encKey [32]byte
	if secret != nil {
		encKey = deriveKeyWithSecret(reversed[8:40], secret)
	} else {
		copy(encKey[:], reversed[8:40])
	}
	encIV := make([]byte, 16)
	copy(encIV, reversed[40:56])
	enc := newAESCTR(encKey[:], encIV)

	// Decrypt the ENTIRE 64-byte header with the keystream.
	// The client encrypts the full header, so bytes [56:64] are at keystream
	// position [56:64]. This also advances the stream to position 64 for
	// subsequent data decryption.
	decrypted := make([]byte, 64)
	dec.XORKeyStream(decrypted, header)

	slog.Debug("obfuscated2 decrypted tail",
		"tail_hex", hex.EncodeToString(decrypted[56:64]))

	// Verify connection type is padded intermediate (0xdddddddd)
	connType := binary.LittleEndian.Uint32(decrypted[56:60])
	if connType != 0xdddddddd {
		return nil, 0, fmt.Errorf("invalid connection type: 0x%08x", connType)
	}

	// Extract DC ID
	dcID := int(int16(binary.LittleEndian.Uint16(decrypted[60:62])))

	return &obfuscatedConn{
		Conn: rawConn,
		enc:  enc,
		dec:  dec,
	}, dcID, nil
}

// generateObfuscated2Header creates a 64-byte header for the outgoing
// connection to Telegram servers. No secret mixing for outgoing connections.
func generateObfuscated2Header(dcID int) (header []byte, enc cipher.Stream, dec cipher.Stream, err error) {
	header = make([]byte, 64)

	for {
		if _, err = io.ReadFull(randReader, header); err != nil {
			return
		}
		// First byte must not match known protocol headers
		if header[0] == 0xef || header[0] == 0x48 || header[0] == 0x50 ||
			header[0] == 0x47 || header[0] == 0x16 || header[0] == 0x14 {
			continue
		}
		// Bytes [4:8] must not be 0x00000000
		if header[4] == 0 && header[5] == 0 && header[6] == 0 && header[7] == 0 {
			continue
		}
		break
	}

	// Set padded intermediate connection type
	binary.LittleEndian.PutUint32(header[56:60], 0xdddddddd)
	// Set DC ID
	binary.LittleEndian.PutUint16(header[60:62], uint16(int16(dcID)))

	// Reversed for encryption direction
	reversed := make([]byte, 64)
	for i := 0; i < 64; i++ {
		reversed[i] = header[63-i]
	}

	// For outgoing to Telegram: no secret mixing, just raw keys
	encKey := make([]byte, 32)
	copy(encKey, header[8:40])
	encIV := make([]byte, 16)
	copy(encIV, header[40:56])

	decKey := make([]byte, 32)
	copy(decKey, reversed[8:40])
	decIV := make([]byte, 16)
	copy(decIV, reversed[40:56])

	enc = newAESCTR(encKey, encIV)
	dec = newAESCTR(decKey, decIV)

	// Encrypt the entire header with the keystream to get the correct encrypted
	// tail at position [56:64], and advance the stream to position 64.
	// Only bytes [56:64] are copied back (the rest stay as plaintext).
	encrypted := make([]byte, 64)
	enc.XORKeyStream(encrypted, header)
	copy(header[56:64], encrypted[56:64])

	return header, enc, dec, nil
}
