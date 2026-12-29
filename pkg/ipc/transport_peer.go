//go:build !windows

package ipc

import (
	"fmt"
	"net"

	"github.com/bonjoski/kit/uds"
)

// verifyPeerCredentials verifies that the connected Unix domain socket peer
// has the exact same UID as the current process via github.com/bonjoski/kit/uds
// (LOCAL_PEERCRED on Darwin, SO_PEERCRED on Linux).
func verifyPeerCredentials(conn net.Conn) error {
	cred, err := uds.GetPeerCred(conn)
	if err != nil {
		return fmt.Errorf("failed to retrieve peer credentials: %w", err)
	}
	if err := uds.RequireSameUID(cred); err != nil {
		return fmt.Errorf("caller UID %d does not match daemon UID (EACCES): %w", cred.UID, err)
	}
	return nil
}
