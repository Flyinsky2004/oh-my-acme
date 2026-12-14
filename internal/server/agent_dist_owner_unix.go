//go:build unix

package server

import (
	"os"
	"syscall"
)

// agentDistOwnedByEUID reports whether info belongs to the user running the
// Server. Cache directories and files must not be owned by another local user,
// who could otherwise pre-create the cache and replace release assets.
func agentDistOwnedByEUID(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return int(stat.Uid) == os.Geteuid()
}
