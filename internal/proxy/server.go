package proxy

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/zaugol/GoMTProxy/internal/stats"
	"github.com/zaugol/GoMTProxy/internal/user"
)

type Config struct {
	Listen         string
	MaxConnections int
	DefaultDomain  string
}

type Server struct {
	cfg     Config
	users   *user.Manager
	stats   *stats.Tracker
	ln      net.Listener
	connSem chan struct{}
	wg      sync.WaitGroup
}

func NewServer(cfg Config, um *user.Manager, st *stats.Tracker) *Server {
	if cfg.MaxConnections <= 0 {
		cfg.MaxConnections = 4096
	}
	return &Server{
		cfg:     cfg,
		users:   um,
		stats:   st,
		connSem: make(chan struct{}, cfg.MaxConnections),
	}
}

func (s *Server) Serve(ctx context.Context) error {
	var err error
	s.ln, err = net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	slog.Info("proxy listening", "addr", s.cfg.Listen)

	go func() {
		<-ctx.Done()
		s.ln.Close()
	}()

	for {
		conn, err := s.ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				s.wg.Wait()
				return nil
			default:
				slog.Error("accept error", "err", err)
				continue
			}
		}

		select {
		case s.connSem <- struct{}{}:
		default:
			conn.Close()
			continue
		}

		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { <-s.connSem }()
			s.handleConnection(ctx, conn)
		}()
	}
}

func (s *Server) Shutdown(ctx context.Context) error {
	if s.ln != nil {
		s.ln.Close()
	}
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Server) handleConnection(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	remote := conn.RemoteAddr()

	// Set handshake deadline
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))

	// Peek at first byte to determine protocol
	buf := make([]byte, 1)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return
	}

	var (
		matchedUser *user.User
		clientConn  net.Conn
		dcID        int
	)

	if buf[0] == tlsHandshake {
		slog.Debug("detected fake TLS connection", "remote", remote)
		matchedUser, clientConn, dcID, err = s.handleFakeTLS(conn, buf)
	} else {
		slog.Debug("detected raw obfuscated2 connection", "remote", remote, "firstByte", fmt.Sprintf("0x%02x", buf[0]))
		matchedUser, clientConn, dcID, err = s.handleRawObfuscated(conn, buf)
	}

	if err != nil {
		slog.Debug("handshake failed", "remote", remote, "err", err)
		return
	}

	// Clear deadline after successful handshake
	conn.SetReadDeadline(time.Time{})

	slog.Info("client connected",
		"user", matchedUser.Name,
		"dc", dcID,
		"remote", remote)

	s.stats.RecordConnection(matchedUser.ID)
	defer s.stats.RecordDisconnection(matchedUser.ID)

	// Connect to Telegram DC
	dcAddr, err := getDCAddr(dcID)
	if err != nil {
		slog.Error("unknown DC", "dc", dcID, "err", err)
		return
	}

	dcConn, err := net.DialTimeout("tcp", dcAddr, 10*time.Second)
	if err != nil {
		slog.Error("DC connect failed", "dc", dcAddr, "err", err)
		return
	}
	defer dcConn.Close()

	// Perform outgoing obfuscated2 handshake with Telegram
	header, enc, dec, err := generateObfuscated2Header(dcID)
	if err != nil {
		slog.Error("generate obfuscated2 header failed", "err", err)
		return
	}
	if _, err := dcConn.Write(header); err != nil {
		slog.Error("send header to DC failed", "err", err)
		return
	}

	serverConn := &obfuscatedConn{
		Conn: dcConn,
		enc:  enc,
		dec:  dec,
	}

	// Relay traffic
	result := relay(clientConn, serverConn)

	s.stats.RecordTraffic(matchedUser.ID, result.upload, result.download)

	slog.Info("client disconnected",
		"user", matchedUser.Name,
		"up", result.upload,
		"down", result.download)
}

func (s *Server) handleFakeTLS(conn net.Conn, firstByte []byte) (*user.User, net.Conn, int, error) {
	remote := conn.RemoteAddr()

	// We already read the first byte, wrap conn to prepend it
	prefixed := &prefixConn{Conn: conn, prefix: firstByte}

	ch, err := parseClientHello(prefixed)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("parse ClientHello: %w", err)
	}

	slog.Debug("parsed ClientHello", "remote", remote, "sni", ch.sni, "sessionIDLen", len(ch.sessionID))

	// Try each user's secret
	var matchedUser *user.User
	for _, u := range s.users.ListUsers() {
		if !u.Enabled {
			continue
		}
		if err := validateClientHello(ch, u.Secret.Raw[:]); err == nil {
			matchedUser = u
			break
		}
	}

	if matchedUser == nil {
		return nil, nil, 0, ErrNoMatchingSecret
	}

	slog.Debug("user matched", "remote", remote, "user", matchedUser.Name)

	// Send ServerHello
	if err := sendServerHello(conn, ch, matchedUser.Secret.Raw[:]); err != nil {
		return nil, nil, 0, fmt.Errorf("send ServerHello: %w", err)
	}

	slog.Debug("sent ServerHello", "remote", remote)

	// Wrap in fake TLS framing
	tlsConn := &fakeTLSConn{Conn: conn}

	// Perform obfuscated2 inside the TLS wrapper
	// Inside fake TLS, obfuscated2 does NOT mix the secret into the key derivation
	obfConn, dcID, err := handleObfuscated2(tlsConn, conn, matchedUser.Secret.Raw[:])
	if err != nil {
		return nil, nil, 0, fmt.Errorf("obfuscated2 inside TLS: %w", err)
	}

	slog.Debug("obfuscated2 handshake complete", "remote", remote, "dc", dcID)

	// Wrap obfuscated conn to read/write through TLS framing
	wrappedConn := &obfuscatedConn{
		Conn: tlsConn,
		enc:  obfConn.enc,
		dec:  obfConn.dec,
	}

	return matchedUser, wrappedConn, dcID, nil
}

func (s *Server) handleRawObfuscated(conn net.Conn, firstByte []byte) (*user.User, net.Conn, int, error) {
	// Read remaining 63 bytes of the 64-byte header
	rest := make([]byte, 63)
	if _, err := io.ReadFull(conn, rest); err != nil {
		return nil, nil, 0, fmt.Errorf("read obfuscated2 header: %w", err)
	}
	header := append(firstByte, rest...)

	reversed := make([]byte, 64)
	for i := 0; i < 64; i++ {
		reversed[i] = header[63-i]
	}

	// Try each user's secret
	for _, u := range s.users.ListUsers() {
		if !u.Enabled {
			continue
		}
		secret := u.Secret.Raw[:]

		decKey := deriveKeyWithSecret(header[8:40], secret)
		decIV := make([]byte, 16)
		copy(decIV, header[40:56])
		dec := newAESCTR(decKey[:], decIV)

		// Decrypt entire 64-byte header so tail is at correct keystream
		// position [56:64], and stream advances to position 64.
		decrypted := make([]byte, 64)
		dec.XORKeyStream(decrypted, header)

		connType := binary.LittleEndian.Uint32(decrypted[56:60])
		if connType != 0xdddddddd {
			continue
		}

		dcID := int(int16(binary.LittleEndian.Uint16(decrypted[60:62])))

		encKey := deriveKeyWithSecret(reversed[8:40], secret)
		encIV := make([]byte, 16)
		copy(encIV, reversed[40:56])
		enc := newAESCTR(encKey[:], encIV)

		obfConn := &obfuscatedConn{
			Conn: conn,
			enc:  enc,
			dec:  dec,
		}
		return u, obfConn, dcID, nil
	}

	return nil, nil, 0, ErrNoMatchingSecret
}

// prefixConn prepends already-read bytes before reading from the underlying connection.
type prefixConn struct {
	net.Conn
	prefix []byte
	read   int
}

func (c *prefixConn) Read(b []byte) (int, error) {
	if c.read < len(c.prefix) {
		n := copy(b, c.prefix[c.read:])
		c.read += n
		return n, nil
	}
	return c.Conn.Read(b)
}

var ErrNoMatchingSecret = net.UnknownNetworkError("no matching secret")
