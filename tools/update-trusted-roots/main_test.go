package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

const committedRoot = "../../pkg/root/public-trusted-root.json"

func TestFormatEndsWithSingleNewline(t *testing.T) {
	raw, err := os.ReadFile(committedRoot)
	if err != nil {
		t.Fatal(err)
	}
	var c bytes.Buffer
	if err := json.Compact(&c, raw); err != nil {
		t.Fatal(err)
	}
	compact := c.Bytes()
	for name, suffix := range map[string]string{"none": "", "newline": "\n", "double newline": "\n\n", "crlf and spaces": " \r\n "} {
		t.Run(name, func(t *testing.T) {
			got, err := format(append(bytes.Clone(compact), suffix...))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.HasSuffix(got, []byte("}\n")) || bytes.HasSuffix(got, []byte("\n\n")) {
				t.Fatalf("want exactly one trailing newline, got tail %q", got[len(got)-3:])
			}
		})
	}
}

// the committed snapshot must already be in final form; otherwise every
// weekly refresh sees a spurious diff on an unchanged upstream.
func TestFormatIsIdempotentOnCommittedRoot(t *testing.T) {
	raw, err := os.ReadFile(committedRoot)
	if err != nil {
		t.Fatal(err)
	}
	got, err := format(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("format changed %s (%d -> %d bytes); re-vendor with `task vendor-public-trusted-root`", committedRoot, len(raw), len(got))
	}
}

func TestFormatRejectsInvalidRoot(t *testing.T) {
	for name, in := range map[string][]byte{
		"too short": []byte(`{}`),
		"not json":  []byte(strings.Repeat("x", 600)),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := format(in); err == nil {
				t.Fatal("want error")
			}
		})
	}
}
