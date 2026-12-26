package proxy

import (
	"bytes"
	"encoding/hex"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"
)

// Keep the actual read behavior covered while checking that debug logs
// never include the synthetic record contents.
func TestFakeTLSReadDoesNotLogPayload(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	for _, payload := range [][]byte{[]byte("private-record"), bytes.Repeat([]byte{0x42}, 100)} {
		logs.Reset()
		client, peer := net.Pipe()
		defer client.Close()
		defer peer.Close()
		client.SetDeadline(time.Now().Add(time.Second))
		peer.SetDeadline(time.Now().Add(time.Second))

		var record bytes.Buffer
		writeRecord(&record, tlsApplicationData, payload)
		writeDone := make(chan error, 1)
		go func() {
			_, err := peer.Write(record.Bytes())
			writeDone <- err
		}()

		wrapped := &fakeTLSConn{Conn: client}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(wrapped, got); err != nil {
			t.Fatal(err)
		}
		if err := <-writeDone; err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatal("record contents changed")
		}
		prefix := payload[:min(len(payload), 64)]
		if strings.Contains(logs.String(), hex.EncodeToString(prefix)) ||
			strings.Contains(logs.String(), string(prefix)) {
			t.Fatal("debug log contains record contents")
		}
	}
}
