package proxy

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"time"
)

var randReader = rand.Reader

const (
	tlsHandshake        byte   = 0x16
	tlsChangeCipherSpec byte   = 0x14
	tlsApplicationData  byte   = 0x17
	tlsVersion12        uint16 = 0x0303
	tlsVersion10        uint16 = 0x0301
	maxTLSPayload              = 16384
	helloTimestampSkew         = 120 // seconds
)

type clientHello struct {
	raw         []byte
	random      [32]byte
	sessionID   []byte
	cipherSuite uint16
	sni         string
}

// parseClientHello reads and parses a TLS ClientHello from the connection.
func parseClientHello(conn net.Conn) (*clientHello, error) {
	// Read TLS record header (5 bytes)
	recHeader := make([]byte, 5)
	if _, err := io.ReadFull(conn, recHeader); err != nil {
		return nil, fmt.Errorf("read record header: %w", err)
	}

	if recHeader[0] != tlsHandshake {
		return nil, errors.New("not a TLS handshake record")
	}

	payloadLen := int(binary.BigEndian.Uint16(recHeader[3:5]))
	if payloadLen > maxTLSPayload+2048 {
		return nil, errors.New("TLS record too large")
	}

	payload := make([]byte, payloadLen)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return nil, fmt.Errorf("read handshake payload: %w", err)
	}

	fullRecord := append(recHeader, payload...)

	// Parse handshake message
	if len(payload) < 4 {
		return nil, errors.New("handshake too short")
	}
	if payload[0] != 0x01 { // ClientHello
		return nil, errors.New("not a ClientHello")
	}

	helloLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	hello := payload[4:]
	if len(hello) < helloLen {
		return nil, errors.New("ClientHello truncated")
	}
	hello = hello[:helloLen]

	ch := &clientHello{raw: fullRecord}

	// Skip client version (2 bytes)
	if len(hello) < 2+32 {
		return nil, errors.New("ClientHello too short for random")
	}
	copy(ch.random[:], hello[2:34])
	pos := 34

	// Session ID
	if pos >= len(hello) {
		return nil, errors.New("no session ID length")
	}
	sidLen := int(hello[pos])
	pos++
	if pos+sidLen > len(hello) {
		return nil, errors.New("session ID overflow")
	}
	ch.sessionID = make([]byte, sidLen)
	copy(ch.sessionID, hello[pos:pos+sidLen])
	pos += sidLen

	// Cipher suites
	if pos+2 > len(hello) {
		return nil, errors.New("no cipher suites")
	}
	csLen := int(binary.BigEndian.Uint16(hello[pos : pos+2]))
	pos += 2
	if csLen >= 2 {
		ch.cipherSuite = binary.BigEndian.Uint16(hello[pos : pos+2])
	}
	pos += csLen

	// Compression methods
	if pos >= len(hello) {
		return nil, errors.New("no compression methods")
	}
	compLen := int(hello[pos])
	pos++
	pos += compLen

	// Extensions
	if pos+2 <= len(hello) {
		extLen := int(binary.BigEndian.Uint16(hello[pos : pos+2]))
		pos += 2
		extEnd := pos + extLen
		if extEnd > len(hello) {
			extEnd = len(hello)
		}
		ch.sni = parseSNI(hello[pos:extEnd])
	}

	return ch, nil
}

func parseSNI(extensions []byte) string {
	pos := 0
	for pos+4 <= len(extensions) {
		extType := binary.BigEndian.Uint16(extensions[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(extensions[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > len(extensions) {
			break
		}
		if extType == 0x0000 { // server_name
			data := extensions[pos : pos+extLen]
			if len(data) < 2 {
				break
			}
			listLen := int(binary.BigEndian.Uint16(data[0:2]))
			data = data[2:]
			if len(data) < listLen {
				break
			}
			for len(data) >= 3 {
				nameType := data[0]
				nameLen := int(binary.BigEndian.Uint16(data[1:3]))
				data = data[3:]
				if nameLen > len(data) {
					break
				}
				if nameType == 0 { // host_name
					return string(data[:nameLen])
				}
				data = data[nameLen:]
			}
		}
		pos += extLen
	}
	return ""
}

// validateClientHello checks if the ClientHello was generated using the given secret.
func validateClientHello(ch *clientHello, secret []byte) error {
	// Find the Random field offset in the raw record
	// Record header(5) + handshake type(1) + handshake len(3) + client version(2) = 11
	randomOffset := 11
	if len(ch.raw) < randomOffset+32 {
		return errors.New("raw record too short")
	}

	// Create a copy with random zeroed out
	modified := make([]byte, len(ch.raw))
	copy(modified, ch.raw)
	for i := 0; i < 32; i++ {
		modified[randomOffset+i] = 0
	}

	// Compute HMAC-SHA256(secret, modified)
	mac := hmac.New(sha256.New, secret)
	mac.Write(modified)
	expected := mac.Sum(nil)

	// XOR with the original random
	for i := 0; i < 32; i++ {
		expected[i] ^= ch.random[i]
	}

	// First 28 bytes should be zero
	for i := 0; i < 28; i++ {
		if expected[i] != 0 {
			return errors.New("HMAC verification failed")
		}
	}

	// Last 4 bytes encode a timestamp
	ts := binary.LittleEndian.Uint32(expected[28:32])
	now := time.Now().Unix()
	diff := int64(ts) - now
	if diff < 0 {
		diff = -diff
	}
	if diff > helloTimestampSkew {
		return errors.New("timestamp out of range")
	}

	return nil
}

// sendServerHello constructs and sends a fake TLS ServerHello response.
// Uses the same approach as mtg: HMAC goes into ServerHello Random field,
// AppData contains only random padding.
func sendServerHello(conn net.Conn, ch *clientHello, secret []byte) error {
	var buf bytes.Buffer

	// Build ServerHello handshake message
	serverHello := buildServerHello(ch)

	// Wrap in TLS Handshake record
	writeRecord(&buf, tlsHandshake, serverHello)

	// ChangeCipherSpec record
	writeRecord(&buf, tlsChangeCipherSpec, []byte{0x01})

	// ApplicationData record with random padding only (no HMAC appended)
	padLen := 1024 + randInt(3072)
	pad := make([]byte, padLen)
	_, _ = rand.Read(pad)
	writeRecord(&buf, tlsApplicationData, pad)

	// Get the complete packet
	packet := buf.Bytes()

	// The ServerHello Random field is at offset 11 in the packet:
	// record header(5) + handshake type(1) + handshake len(3) + version(2) = 11
	const randomOffset = 11

	// Zero the Random field before HMAC computation
	for i := 0; i < 32; i++ {
		packet[randomOffset+i] = 0
	}

	// Compute HMAC-SHA256(secret, clientRandom + packet_with_zeroed_random)
	mac := hmac.New(sha256.New, secret)
	mac.Write(ch.random[:])
	mac.Write(packet)
	digest := mac.Sum(nil)

	// Write HMAC digest into the ServerHello Random field
	copy(packet[randomOffset:randomOffset+32], digest)

	_, err := conn.Write(packet)
	return err
}

func buildServerHello(ch *clientHello) []byte {
	var hello bytes.Buffer

	// Handshake type: ServerHello (0x02)
	hello.WriteByte(0x02)
	// Length placeholder (3 bytes)
	hello.Write([]byte{0, 0, 0})

	// Server version: TLS 1.2
	hello.Write([]byte{0x03, 0x03})

	// Server random (32 bytes)
	serverRandom := make([]byte, 32)
	_, _ = rand.Read(serverRandom)
	hello.Write(serverRandom)

	// Session ID (echo client's)
	hello.WriteByte(byte(len(ch.sessionID)))
	hello.Write(ch.sessionID)

	// Cipher suite (echo first from client)
	binary.Write(&hello, binary.BigEndian, ch.cipherSuite)

	// Compression method: null
	hello.WriteByte(0x00)

	// Extensions
	var ext bytes.Buffer

	// supported_versions extension (TLS 1.3)
	ext.Write([]byte{0x00, 0x2b}) // type
	ext.Write([]byte{0x00, 0x02}) // length
	ext.Write([]byte{0x03, 0x04}) // TLS 1.3

	// key_share extension (x25519)
	pubKey := make([]byte, 32)
	_, _ = rand.Read(pubKey)
	ext.Write([]byte{0x00, 0x33})       // type
	keyShareData := make([]byte, 0, 36) // group(2) + key_len(2) + key(32)
	keyShareData = append(keyShareData, 0x00, 0x1d)
	keyShareData = append(keyShareData, 0x00, 0x20)
	keyShareData = append(keyShareData, pubKey...)
	binary.Write(&ext, binary.BigEndian, uint16(len(keyShareData)))
	ext.Write(keyShareData)

	// Write extensions length + data
	binary.Write(&hello, binary.BigEndian, uint16(ext.Len()))
	hello.Write(ext.Bytes())

	// Fix the length field (bytes 1-3)
	result := hello.Bytes()
	bodyLen := len(result) - 4
	result[1] = byte(bodyLen >> 16)
	result[2] = byte(bodyLen >> 8)
	result[3] = byte(bodyLen)

	return result
}

func writeRecord(buf *bytes.Buffer, recType byte, payload []byte) {
	buf.WriteByte(recType)
	buf.Write([]byte{0x03, 0x03}) // TLS 1.2
	binary.Write(buf, binary.BigEndian, uint16(len(payload)))
	buf.Write(payload)
}

func randInt(max int) int {
	n, _ := rand.Int(randReader, big.NewInt(int64(max)))
	return int(n.Int64())
}

// fakeTLSConn wraps a connection to frame data in TLS Application Data records.
type fakeTLSConn struct {
	net.Conn
	readBuf bytes.Buffer
}

func (c *fakeTLSConn) Read(b []byte) (int, error) {
	// Return buffered data first
	if c.readBuf.Len() > 0 {
		return c.readBuf.Read(b)
	}

	// Read TLS record header
	header := make([]byte, 5)
	if _, err := io.ReadFull(c.Conn, header); err != nil {
		return 0, err
	}

	recType := header[0]
	payloadLen := int(binary.BigEndian.Uint16(header[3:5]))

	slog.Debug("fakeTLS reading record",
		"recType", fmt.Sprintf("0x%02x", recType),
		"version", fmt.Sprintf("0x%02x%02x", header[1], header[2]),
		"payloadLen", payloadLen)

	payload := make([]byte, payloadLen)
	if _, err := io.ReadFull(c.Conn, payload); err != nil {
		return 0, err
	}

	if payloadLen > 0 && payloadLen <= 64 {
		slog.Debug("fakeTLS record payload", "hex", hex.EncodeToString(payload))
	} else if payloadLen > 64 {
		slog.Debug("fakeTLS record payload (first 64 bytes)", "hex", hex.EncodeToString(payload[:64]))
	}

	// Skip non-application data records
	if recType != tlsApplicationData {
		return c.Read(b) // recurse to read next record
	}

	n := copy(b, payload)
	if n < len(payload) {
		c.readBuf.Write(payload[n:])
	}
	return n, nil
}

func (c *fakeTLSConn) Write(b []byte) (int, error) {
	total := 0
	for len(b) > 0 {
		chunk := b
		if len(chunk) > maxTLSPayload {
			chunk = chunk[:maxTLSPayload]
		}

		var rec [5]byte
		rec[0] = tlsApplicationData
		rec[1] = 0x03
		rec[2] = 0x03
		binary.BigEndian.PutUint16(rec[3:5], uint16(len(chunk)))

		// Write header + payload together to avoid split writes
		combined := make([]byte, 5+len(chunk))
		copy(combined, rec[:])
		copy(combined[5:], chunk)
		if _, err := c.Conn.Write(combined); err != nil {
			return total, err
		}
		total += len(chunk)
		b = b[len(chunk):]
	}
	return total, nil
}
