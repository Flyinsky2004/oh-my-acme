//go:build !unix

package server

import "os"

// agentDistOwnedByEUID is a no-op on platforms without Unix ownership.
func agentDistOwnedByEUID(os.FileInfo) bool { return true }
