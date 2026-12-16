//go:build !windows

package ipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const staleSocketProbeTimeout = 1 * time.Second

// DefaultSocketPath returns the standard secure location of the aegisboxd IPC socket.
func DefaultSocketPath() (string, error) {
	if env := strings.TrimSpace(os.Getenv("AEGISBOX_HOME")); env != "" {
		return filepath.Join(filepath.Clean(env), "aegisboxd.sock"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("failed to determine user home directory: %w", err)
	}
	return filepath.Join(home, ".aegisbox", "aegisboxd.sock"), nil
}

// secureListener wraps a net.Listener to enforce peer credential verification
// on every accepted connection before handing it off to gRPC.
type secureListener struct {
	net.Listener
}

func (l *secureListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}

	if err := verifyPeerCredentials(conn); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("peer credential verification failed: %w", err)
	}

	return conn, nil
}

// ListenSecureIPC initializes the local Unix domain socket listener with strict
// adversarial filesystem permissions and peer credential verification.
func ListenSecureIPC(socketPath string) (net.Listener, error) {
	if socketPath == "" {
		var err error
		socketPath, err = DefaultSocketPath()
		if err != nil {
			return nil, err
		}
	}

	if len(socketPath) >= 104 {
		return nil, fmt.Errorf("socket path length %d exceeds POSIX sockaddr_un limit of 103 characters: %s", len(socketPath), socketPath)
	}

	cleanSocket, parentDir, sockName, err := validateConfinedBase(socketPath)
	if err != nil {
		return nil, fmt.Errorf("invalid socket path: %w", err)
	}

	// Confine parent directory traversal/creation strictly via os.OpenRoot.
	parentRoot, err := openConfinedParentDir(parentDir, 0700, true)
	if err != nil {
		return nil, fmt.Errorf("failed to confine parent directory %s: %w", parentDir, err)
	}
	defer parentRoot.Close()

	fi, err := parentRoot.Stat(".")
	if err != nil {
		return nil, fmt.Errorf("failed to stat confined parent directory %s: %w", parentDir, err)
	}
	if fi.Mode().Perm() != 0700 {
		if err := parentRoot.Chmod(".", 0700); err != nil {
			return nil, fmt.Errorf("failed to enforce 0700 permissions on %s: %w", parentDir, err)
		}
	}

	// Remove stale socket if present without following symlinks.
	if sfi, err := parentRoot.Lstat(sockName); err == nil {
		if sfi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("security violation: socket path %s is a symbolic link", cleanSocket)
		}
		if sfi.IsDir() {
			return nil, fmt.Errorf("security violation: socket path %s is a directory", cleanSocket)
		}
		if sfi.Mode()&os.ModeSocket != 0 {
			// Bounded probe prevents indefinite blocking on an unresponsive socket.
			testConn, dialErr := net.DialTimeout("unix", cleanSocket, staleSocketProbeTimeout)
			if dialErr == nil {
				_ = testConn.Close()
				return nil, errors.New("another active aegisboxd daemon is already listening on this socket")
			}
		}
		// Stale socket or non-socket file, safe to unlink inside parentRoot.
		if err := parentRoot.Remove(sockName); err != nil {
			return nil, fmt.Errorf("failed to unlink stale socket %s: %w", cleanSocket, err)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("failed to stat socket path %s: %w", cleanSocket, err)
	}

	rawListener, err := net.Listen("unix", cleanSocket)
	if err != nil {
		return nil, fmt.Errorf("failed to bind unix socket on %s: %w", cleanSocket, err)
	}

	// Enforce 0600 on the socket file inside parentRoot.
	if err := parentRoot.Chmod(sockName, 0600); err != nil {
		_ = rawListener.Close()
		return nil, fmt.Errorf("failed to set 0600 permissions on socket: %w", err)
	}

	return &secureListener{Listener: rawListener}, nil
}

// VerifyPeerCredentials verifies that the connected Unix domain socket peer
// has the exact same UID as the current process using LOCAL_PEERCRED / SO_PEERCRED.
func VerifyPeerCredentials(conn net.Conn) error {
	return verifyPeerCredentials(conn)
}

// DialSecureIPC establishes a client connection to the local aegisboxd socket
// and verifies the server's peer UID via kernel credentials to prevent socket-swap TOCTOU.
func DialSecureIPC(ctx context.Context, socketPath string) (net.Conn, error) {
	if socketPath == "" {
		var err error
		socketPath, err = DefaultSocketPath()
		if err != nil {
			return nil, err
		}
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return nil, err
	}
	if err := verifyPeerCredentials(conn); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("server peer credential verification failed: %w", err)
	}
	return conn, nil
}
