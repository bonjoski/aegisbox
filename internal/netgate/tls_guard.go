package netgate

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	// DefaultTLS443PeekTimeout bounds how long the TCP :443 ClientHello guard waits
	// for the initial 3-byte TLS record header (slow-loris / stall DoS bound).
	DefaultTLS443PeekTimeout = 2 * time.Second
)

var (
	// ErrCleartextOnTLS443Blocked is returned when outbound TCP :443 traffic does not begin
	// with a valid TLS Handshake record (e.g., cleartext HTTP-over-443 C2 callbacks).
	ErrCleartextOnTLS443Blocked = errors.New("netgate: cleartext or non-TLS traffic blocked on port 443")
)

// ValidateTLS443Header enforces that the first 3 bytes of an outbound TCP :443 stream
// match a valid TLS Handshake record: ContentType == 0x16 and legacy version 0x03 0x01..0x04.
// Rejects cleartext HTTP verbs (GET, POST, HEAD, PUT, HTTP) and arbitrary non-TLS C2 banners.
func ValidateTLS443Header(hdr []byte) error {
	if len(hdr) < 3 {
		return fmt.Errorf("%w: truncated 3-byte TLS header", ErrCleartextOnTLS443Blocked)
	}
	if hdr[0] == 0x16 && hdr[1] == 0x03 && hdr[2] >= 0x01 && hdr[2] <= 0x04 {
		return nil
	}
	return fmt.Errorf("%w: unexpected record prefix 0x%02x%02x%02x", ErrCleartextOnTLS443Blocked, hdr[0], hdr[1], hdr[2])
}

// InspectTLS443ClientHello peeks the first 3 bytes of conn using io.ReadFull (resistant to
// 1-byte TCP fragmentation) under a bounded read deadline. On failure or deadline-reset
// failure, the connection fails closed and preserves underlying error wrapping (%w).
func InspectTLS443ClientHello(conn net.Conn, readTimeout time.Duration) ([]byte, error) {
	if conn == nil {
		return nil, fmt.Errorf("%w: nil connection", ErrCleartextOnTLS443Blocked)
	}
	if readTimeout <= 0 {
		readTimeout = DefaultTLS443PeekTimeout
	}
	if err := conn.SetReadDeadline(time.Now().Add(readTimeout)); err != nil {
		return nil, fmt.Errorf("%w: set read deadline: %w", ErrCleartextOnTLS443Blocked, err)
	}

	var hdr [3]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		_ = conn.SetReadDeadline(time.Time{})
		return nil, fmt.Errorf("%w: read TLS ClientHello header: %w", ErrCleartextOnTLS443Blocked, err)
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("%w: clear read deadline: %w", ErrCleartextOnTLS443Blocked, err)
	}
	if err := ValidateTLS443Header(hdr[:]); err != nil {
		return nil, err
	}
	return hdr[:], nil
}

// TLS443GuardConn wraps a net.Conn after validating its 3-byte TLS ClientHello header,
// transparently replaying those 3 bytes to downstream readers with mutex synchronization
// so concurrent Read/Close calls remain race-free.
type TLS443GuardConn struct {
	net.Conn
	mu     sync.Mutex
	prefix []byte
	closed bool
}

// NewTLS443GuardConn validates the initial 3-byte TLS Handshake header on conn and returns a
// wrapped net.Conn that replays the peeked header. On rejection, conn is closed immediately.
func NewTLS443GuardConn(conn net.Conn, readTimeout time.Duration) (*TLS443GuardConn, error) {
	hdr, err := InspectTLS443ClientHello(conn, readTimeout)
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, err
	}
	pref := make([]byte, len(hdr))
	copy(pref, hdr)
	return &TLS443GuardConn{
		Conn:   conn,
		prefix: pref,
	}, nil
}

// Read replays the 3 peeked TLS header bytes first (under lock), then reads directly from Conn.
func (c *TLS443GuardConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()
	return c.Conn.Read(p)
}

// Close marks the guard closed and closes the underlying net.Conn.
func (c *TLS443GuardConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.prefix = nil
	c.mu.Unlock()
	return c.Conn.Close()
}
