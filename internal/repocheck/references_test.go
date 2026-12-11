package repocheck

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	goTestFunc  = regexp.MustCompile(`(?m)^func ((?:Test|Fuzz|Benchmark)[A-Za-z0-9_]+)\(`)
	docTestRef  = regexp.MustCompile("`((?:Test|Fuzz|Benchmark)[A-Za-z0-9_]+)`")
	docMarkdown = regexp.MustCompile(`\]\(([^)\s]+)\)`)
)

// TestMarkdownReferences keeps the evidence ledgers honest: every backticked
// Go test name must exist, and every relative Markdown link must resolve.
func TestMarkdownReferences(t *testing.T) {
	root := repoRoot(t)

	testFuncs := make(map[string]bool)
	for _, path := range walkRepo(t, root, "_test.go") {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", relPath(root, path), err)
		}
		for _, match := range goTestFunc.FindAllStringSubmatch(string(data), -1) {
			testFuncs[match[1]] = true
		}
	}

	for _, path := range walkRepo(t, root, ".md") {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", relPath(root, path), err)
		}
		rel := relPath(root, path)
		text := stripFencedCode(string(data))
		for lineNo, line := range strings.Split(text, "\n") {
			for _, match := range docTestRef.FindAllStringSubmatch(line, -1) {
				if !testFuncs[match[1]] {
					t.Errorf("%s:%d: references %q, but no such test function exists in a *_test.go file", rel, lineNo+1, match[1])
				}
			}
			for _, match := range docMarkdown.FindAllStringSubmatch(line, -1) {
				target := strings.Trim(match[1], "<>")
				if target == "" || strings.HasPrefix(target, "#") || strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
					continue
				}
				targetPath := strings.SplitN(target, "#", 2)[0]
				if targetPath == "" {
					continue
				}
				resolved := filepath.Clean(filepath.Join(filepath.Dir(path), filepath.FromSlash(targetPath)))
				if _, err := os.Stat(resolved); err != nil {
					t.Errorf("%s:%d: link target %q does not exist", rel, lineNo+1, target)
				}
			}
		}
	}
}
