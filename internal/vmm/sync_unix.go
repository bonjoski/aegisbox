//go:build darwin

package vmm

import (
	"golang.org/x/sys/unix"
)

// FlushVirtiofsCache syncs filesystem pagecaches.
func FlushVirtiofsCache() {
	_ = unix.Sync()
}
