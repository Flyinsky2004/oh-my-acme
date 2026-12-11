package acme

import (
	"strings"
	"testing"
)

// This file backfills property coverage for historical fixes. The ledger that
// maps each property to its source commit, production function and earlier
// example tests is docs/historical-bug-properties.md.

// dohAnswer mirrors the subset of the DNS-over-HTTPS JSON answer shape that
// parseTXTAnswers consumes. It is an alias (not a defined type) so generated
// values can be passed to the production function's anonymous struct slice.
type dohAnswer = struct {
	Type int    `json:"type"`
	Data string `json:"data"`
}

// generatedTXT is one generated answer together with the metadata the oracle
// needs. Expected values are accumulated from raw TXT values directly; the
// wire form is never parsed back by the test.
type generatedTXT struct {
	txt  bool
	raw  string
	wire string
}

// legalTXTValue projects arbitrary fuzz input onto the character set of ACME
// DNS-01 challenge values. Keeping generated values free of unescaped quote
// characters keeps the generated presentation form legal.
func legalTXTValue(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		switch {
		case r >= 'a' && r <= 'z',
			r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9',
			r == '-', r == '_', r == '=', r == '+', r == '/':
			b.WriteRune(r)
		default:
			b.WriteByte('x')
		}
	}
	return b.String()
}

// txtWire renders the RFC 1035 presentation form: an unquoted value, or the
// value wrapped in exactly one pair of double quotes.
func txtWire(value string, quoted bool) string {
	if quoted {
		return `"` + value + `"`
	}
	return value
}

func sameStrings(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// FuzzParseTXTAnswers covers 8333d5a ("dns广播修复"): the DoH JSON API returns
// TXT data wrapped in double quotes. Before the fix the raw quoted string was
// compared against the unquoted ACME challenge value, so propagation never
// succeeded and issuance timed out. The property generates up to two TXT
// values plus non-TXT decoys (including between the TXT answers), accumulates
// the expected values directly from the generated metadata, and asserts that
// exactly those raw values come back in order.
func FuzzParseTXTAnswers(f *testing.F) {
	f.Add("challenge-token", "second-token", true, false, true, true, false)
	f.Add("", "", true, true, false, false, false)
	f.Add("plain-value", "", false, false, false, true, false)
	f.Add("first", "second", false, true, true, true, true) // decoy first
	f.Add("alpha", "beta", true, true, true, true, false)   // decoy between TXT values
	f.Fuzz(func(t *testing.T, first, second string, quotedFirst, quotedSecond, includeSecond, includeDecoy, decoyFirst bool) {
		firstValue := legalTXTValue(first)
		entries := []generatedTXT{{
			txt:  true,
			raw:  firstValue,
			wire: txtWire(firstValue, quotedFirst),
		}}
		if includeSecond {
			secondValue := legalTXTValue(second)
			entries = append(entries, generatedTXT{
				txt:  true,
				raw:  secondValue,
				wire: txtWire(secondValue, quotedSecond),
			})
		}
		// '@' cannot appear in legalTXTValue output, so the decoy is
		// guaranteed distinct from every generated TXT value even when the
		// fuzz input is empty or coincidentally looks like the decoy prefix.
		decoy := "@decoy-" + firstValue
		if includeDecoy {
			decoyEntry := generatedTXT{txt: false, raw: decoy, wire: decoy}
			switch {
			case decoyFirst:
				entries = append([]generatedTXT{decoyEntry}, entries...)
			case includeSecond:
				entries = append(entries[:1], append([]generatedTXT{decoyEntry}, entries[1:]...)...)
			default:
				entries = append(entries, decoyEntry)
			}
		}

		answers := make([]dohAnswer, 0, len(entries))
		var want []string
		for _, entry := range entries {
			recordType := 1 // A record: must be ignored by the parser.
			if entry.txt {
				recordType = 16
				want = append(want, entry.raw)
			}
			answers = append(answers, dohAnswer{Type: recordType, Data: entry.wire})
		}

		got := parseTXTAnswers(answers)
		if !sameStrings(got, want) {
			t.Fatalf("parseTXTAnswers(%+v) = %q, want %q", answers, got, want)
		}
		for _, value := range want {
			if !contains(got, value) {
				t.Fatalf("contains(parseTXTAnswers(%+v), %q) = false, want true", answers, value)
			}
		}
		if contains(got, decoy) {
			t.Fatalf("non-TXT decoy %q leaked into parsed values: %q", decoy, got)
		}
	})
}

// TestParseTXTAnswersBoundaries pins the boundary presentations that a random
// generator rarely reaches: an empty answer set, a TXT-only empty set, a
// quoted empty value, and multiple TXT values interleaved with a decoy (the
// wildcard+apex shape whose per-name multiplicity is handled by
// waitPropagation).
func TestParseTXTAnswersBoundaries(t *testing.T) {
	cases := []struct {
		name    string
		answers []dohAnswer
		want    []string
	}{
		{name: "no answers", answers: nil, want: []string{}},
		{name: "only non-TXT", answers: []dohAnswer{{Type: 1, Data: `"1.2.3.4"`}}, want: []string{}},
		{name: "quoted empty TXT", answers: []dohAnswer{{Type: 16, Data: `""`}}, want: []string{""}},
		{name: "two values one name", answers: []dohAnswer{
			{Type: 16, Data: `"apex-value"`},
			{Type: 16, Data: `"wildcard-value"`},
		}, want: []string{"apex-value", "wildcard-value"}},
		{name: "two TXT one decoy", answers: []dohAnswer{
			{Type: 16, Data: `"first"`},
			{Type: 1, Data: "nontxt-decoy"},
			{Type: 16, Data: "second"},
		}, want: []string{"first", "second"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := parseTXTAnswers(c.answers); !sameStrings(got, c.want) {
				t.Fatalf("parseTXTAnswers(%+v) = %q, want %q", c.answers, got, c.want)
			}
		})
	}
}
