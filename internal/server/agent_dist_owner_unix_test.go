//go:build unix

package server

import (
	"os"
	"syscall"
	"testing"
)

// agentDistFakeFileInfo overrides only the ownership reported to the cache
// trust check, so a foreign owner can be tested without root or chown.
type agentDistFakeFileInfo struct {
	os.FileInfo
	uid uint32
}

func (f agentDistFakeFileInfo) Sys() any { return &syscall.Stat_t{Uid: f.uid} }

func TestAgentDistOwnedByEUIDRejectsForeignOwner(t *testing.T) {
	info, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !agentDistOwnedByEUID(info) {
		t.Fatal("the current user's cache entry was rejected")
	}
	foreign := agentDistFakeFileInfo{FileInfo: info, uid: uint32(os.Geteuid()) + 1}
	if agentDistOwnedByEUID(foreign) {
		t.Fatal("a foreign-owned cache entry was trusted")
	}
}
