package repocheck

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

var (
	lessonRule = regexp.MustCompile(`^\*\*.+\*\*$`)
	lessonSeen = regexp.MustCompile(`^- Seen ([0-9]+)× \(([0-9]{4}-[0-9]{2}-[0-9]{2}(?:, [0-9]{4}-[0-9]{2}-[0-9]{2})*)\)\.$`)
)

const lessonFormat = `required entry format:
  **<one-sentence rule>**
  - <source commit / issue and consequence>
  - <fix commit>
  - Done right: <correct example>
  - Seen N× (YYYY-MM-DD, ...).`

func TestLessonsFormat(t *testing.T) {
	root := repoRoot(t)
	path := filepath.Join(root, "LESSONS.md")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read LESSONS.md: %v", err)
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")

	entries := 0
	seenRules := make(map[string]int)
	for i := 0; i < len(lines); i++ {
		if !lessonRule.MatchString(lines[i]) {
			continue
		}
		entries++
		rule := strings.TrimSpace(lines[i])
		if previous, ok := seenRules[rule]; ok {
			t.Errorf("LESSONS.md:%d: duplicate rule already recorded at line %d; update the existing entry instead", i+1, previous)
		} else {
			seenRules[rule] = i + 1
		}
		if i+4 >= len(lines) {
			t.Errorf("LESSONS.md:%d: incomplete entry; %s", i+1, lessonFormat)
			continue
		}
		for offset, prefix := range []string{"- ", "- ", "- Done right: "} {
			line := lines[i+1+offset]
			if !strings.HasPrefix(line, prefix) || strings.TrimSpace(strings.TrimPrefix(line, prefix)) == "" {
				t.Errorf("LESSONS.md:%d: expected line %d to start with %q and carry content; %s", i+2+offset, offset+2, prefix, lessonFormat)
			}
		}
		match := lessonSeen.FindStringSubmatch(lines[i+4])
		if match == nil {
			t.Errorf("LESSONS.md:%d: invalid Seen line %q; %s", i+5, lines[i+4], lessonFormat)
		} else {
			count, countErr := strconv.Atoi(match[1])
			if countErr != nil {
				t.Errorf("LESSONS.md:%d: invalid Seen count %q", i+5, match[1])
			}
			dates := strings.Split(match[2], ", ")
			if countErr == nil && count != len(dates) {
				t.Errorf("LESSONS.md:%d: Seen %d× lists %d dates; count independent events only", i+5, count, len(dates))
			}
			for _, date := range dates {
				if _, err := time.Parse("2006-01-02", date); err != nil {
					t.Errorf("LESSONS.md:%d: invalid date %q", i+5, date)
				}
			}
		}
		if next := i + 5; next < len(lines) {
			trimmed := strings.TrimSpace(lines[next])
			if trimmed != "" && !lessonRule.MatchString(lines[next]) {
				t.Errorf("LESSONS.md:%d: entries are exactly four lines; move extra detail into one of those lines; %s", i+6, lessonFormat)
			}
		}
		i += 4
	}
	if entries == 0 {
		t.Fatal("LESSONS.md contains no entries; " + lessonFormat)
	}
}
