package agent

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/Flyinsky2004/oh-my-acme/internal/protocol"
)

const (
	http01ActionPresent = "present"
	http01ActionCleanup = "cleanup"

	// http01ChallengeDir is the only subtree the agent may create under the
	// configured webroot.
	http01ChallengeDir = ".well-known/acme-challenge"

	// A token uses the URL-safe Base64 alphabet without padding; the server's
	// contract allows 22..200 characters. The key authorization is the token,
	// a dot, and the SHA-256 JWK thumbprint (43 URL-safe Base64 characters).
	http01MinTokenLen   = 22
	http01MaxTokenLen   = 200
	http01ThumbprintLen = 43

	// Existing files are read with a hard bound so a planted file cannot make
	// the agent allocate an unbounded amount of memory.
	http01MaxExistingSize = 4 << 10
)

// http01ConflictError reports a safe, fixed conflict description. It never
// contains request material (token, key authorization, or paths).
type http01ConflictError struct {
	message string
}

func (e *http01ConflictError) Error() string { return e.message }

// openHTTP01Webroot validates the configured webroot before the agent starts.
// The directory must already exist, because the operator is expected to create
// a trusted tree that the web server can read but not write.
func openHTTP01Webroot(path string) (*os.Root, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("webroot must be an absolute path")
	}
	if filepath.Clean(path) != path {
		return nil, errors.New("webroot must be a clean absolute path")
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("webroot: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("webroot must not be a symbolic link")
	}
	if !fi.IsDir() {
		return nil, errors.New("webroot must be a directory")
	}
	return os.OpenRoot(path)
}

// handleHTTP01 presents or cleans up one ACME HTTP-01 file. All response
// bodies carry the local agent ID, a success flag, and only fixed error text:
// request token, content, and paths are never echoed or logged.
func (a *Agent) handleHTTP01(w http.ResponseWriter, r *http.Request) {
	respond := func(status int, success bool, message string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		writeJSON(w, protocol.HTTP01Response{
			AgentID: a.cfg.AgentID,
			Success: success,
			Error:   message,
		})
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	var req protocol.HTTP01Request
	if err := decodeStrictJSON(r, &req); err != nil {
		respond(http.StatusBadRequest, false, "invalid HTTP-01 request")
		return
	}
	if a.cfg.AgentID == "" || req.AgentID != a.cfg.AgentID {
		respond(http.StatusForbidden, false, "agent ID mismatch")
		return
	}
	if a.http01Root == nil {
		respond(http.StatusConflict, false, "HTTP-01 webroot is not configured")
		return
	}
	if req.Action != http01ActionPresent && req.Action != http01ActionCleanup {
		respond(http.StatusBadRequest, false, "invalid HTTP-01 action")
		return
	}
	if !validHTTP01Token(req.Token) || !validHTTP01KeyAuthorization(req.Token, req.KeyAuthorization) {
		respond(http.StatusBadRequest, false, "invalid HTTP-01 challenge")
		return
	}

	a.http01Mu.Lock()
	defer a.http01Mu.Unlock()

	var err error
	if req.Action == http01ActionPresent {
		err = a.presentHTTP01Challenge(req.Token, req.KeyAuthorization)
	} else {
		err = a.cleanupHTTP01Challenge(req.Token, req.KeyAuthorization)
	}
	if err != nil {
		var conflict *http01ConflictError
		if errors.As(err, &conflict) {
			respond(http.StatusConflict, false, conflict.message)
			return
		}
		a.log.Warn("HTTP-01 challenge operation failed", "action", req.Action)
		respond(http.StatusInternalServerError, false, "HTTP-01 challenge operation failed")
		return
	}
	respond(http.StatusOK, true, "")
}

func validHTTP01Token(token string) bool {
	if len(token) < http01MinTokenLen || len(token) > http01MaxTokenLen {
		return false
	}
	return isURLSafeBase64(token)
}

func validHTTP01KeyAuthorization(token, keyAuthorization string) bool {
	prefix := token + "."
	if len(keyAuthorization) != len(prefix)+http01ThumbprintLen {
		return false
	}
	if !strings.HasPrefix(keyAuthorization, prefix) {
		return false
	}
	return isURLSafeBase64(keyAuthorization[len(prefix):])
}

// isURLSafeBase64 accepts only letters, digits, hyphen, and underscore.
func isURLSafeBase64(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// ensureHTTP01Dir creates the two fixed directory levels when missing and
// rejects symlinks or non-directories in their place. The levels are chmodded
// so the web server can traverse them regardless of the process umask.
func (a *Agent) ensureHTTP01Dir() error {
	for _, dir := range []string{".well-known", http01ChallengeDir} {
		fi, err := a.http01Root.Lstat(dir)
		if errors.Is(err, os.ErrNotExist) {
			if mkErr := a.http01Root.Mkdir(dir, 0o755); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
				return mkErr
			}
			fi, err = a.http01Root.Lstat(dir)
		}
		if err != nil {
			return err
		}
		if !fi.IsDir() {
			return &http01ConflictError{"HTTP-01 webroot contains a non-directory path component"}
		}
		if fi.Mode().Perm()&0o755 != 0o755 {
			if err := a.http01Root.Chmod(dir, 0o755); err != nil {
				return err
			}
		}
	}
	return nil
}

// presentHTTP01Challenge publishes keyAuthorization under the token name. A
// repeated present of the same value succeeds; a different existing value or a
// non-regular target is a conflict. The file appears atomically via a
// same-directory hard link and is never an overwrite.
func (a *Agent) presentHTTP01Challenge(token, keyAuthorization string) error {
	if err := a.ensureHTTP01Dir(); err != nil {
		return err
	}
	name := http01ChallengeDir + "/" + token

	fi, err := a.http01Root.Lstat(name)
	switch {
	case err == nil:
		return a.checkHTTP01Existing(name, fi, keyAuthorization)
	case !errors.Is(err, os.ErrNotExist):
		return err
	}

	tmpName := http01ChallengeDir + "/.oma-http01-" + rand.Text()
	f, err := a.http01Root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	discard := func() {
		_ = f.Close()
		_ = a.http01Root.Remove(tmpName)
	}
	if err := f.Chmod(0o644); err != nil {
		discard()
		return err
	}
	if _, err := f.WriteString(keyAuthorization); err != nil {
		discard()
		return err
	}
	if err := f.Sync(); err != nil {
		discard()
		return err
	}
	if err := f.Close(); err != nil {
		_ = a.http01Root.Remove(tmpName)
		return err
	}
	if err := a.http01Root.Link(tmpName, name); err != nil {
		_ = a.http01Root.Remove(tmpName)
		if errors.Is(err, os.ErrExist) {
			fi, statErr := a.http01Root.Lstat(name)
			if statErr != nil {
				return statErr
			}
			return a.checkHTTP01Existing(name, fi, keyAuthorization)
		}
		return err
	}
	if err := a.http01Root.Remove(tmpName); err != nil {
		a.log.Warn("cannot remove a temporary HTTP-01 challenge file")
	}
	return nil
}

// cleanupHTTP01Challenge removes only the named token when it is a regular
// file whose content matches exactly. A missing target succeeds; anything
// else is left untouched.
func (a *Agent) cleanupHTTP01Challenge(token, keyAuthorization string) error {
	name := http01ChallengeDir + "/" + token
	fi, err := a.http01Root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := a.checkHTTP01Existing(name, fi, keyAuthorization); err != nil {
		return err
	}
	if err := a.http01Root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (a *Agent) checkHTTP01Existing(name string, fi os.FileInfo, want string) error {
	if !fi.Mode().IsRegular() {
		return &http01ConflictError{"HTTP-01 challenge path is not a regular file"}
	}
	got, err := a.readHTTP01File(name)
	if err != nil {
		return err
	}
	if got != want {
		return &http01ConflictError{"HTTP-01 challenge content conflict"}
	}
	return nil
}

func (a *Agent) readHTTP01File(name string) (string, error) {
	f, err := a.http01Root.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", &http01ConflictError{"HTTP-01 challenge path is not a regular file"}
	}
	data, err := io.ReadAll(io.LimitReader(f, http01MaxExistingSize+1))
	if err != nil {
		return "", err
	}
	if len(data) > http01MaxExistingSize {
		return "", &http01ConflictError{"HTTP-01 challenge file is too large"}
	}
	return string(data), nil
}
