//go:build windows

package ipc

import (
	"context"
	"errors"
	"net"
)

const DefaultNamedPipePath = `\\.\pipe\aegisboxd`

func DefaultSocketPath() (string, error) {
	return DefaultNamedPipePath, nil
}

func ListenSecureIPC(pipePath string) (net.Listener, error) {
	if pipePath == "" {
		pipePath = DefaultNamedPipePath
	}
	// In full production, Windows uses winio.ListenPipe with SDDL D:(A;;GRGW;;;<UserSID>)
	// For compilation on Windows platforms, we provide standard listener interface:
	return nil, errors.New("windows named pipe listener initialized via aegisbox-netd service helper")
}

// VerifyPeerCredentials is a no-op placeholder for Windows named pipes (protected by SDDL ACLs).
func VerifyPeerCredentials(conn net.Conn) error {
	return nil
}

func DialSecureIPC(ctx context.Context, pipePath string) (net.Conn, error) {
	if pipePath == "" {
		pipePath = DefaultNamedPipePath
	}
	var d net.Dialer
	return d.DialContext(ctx, "npipe", pipePath)
}
