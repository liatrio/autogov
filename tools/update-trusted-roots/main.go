// Command update-trusted-roots re-vendors the embedded public-good Sigstore
// trusted root (pkg/root/public-trusted-root.json) from the canonical Sigstore
// TUF repo (sigstore/root-signing). Run it via `task vendor-public-trusted-root`
// after a Sigstore key rotation instead of hand-editing the file. Verification
// at runtime stays on the embedded snapshot, so this is a maintenance step, not
// a runtime dependency.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	"github.com/sigstore/sigstore-go/pkg/tuf"
)

// must be run from the repo root (e.g. via `task vendor-public-trusted-root`).
const out = "pkg/root/public-trusted-root.json"

func main() {
	client, err := tuf.New(tuf.DefaultOptions())
	if err != nil {
		fmt.Fprintf(os.Stderr, "tuf client: %v\n", err)
		os.Exit(1)
	}
	data, err := client.GetTarget("trusted_root.json")
	if err != nil {
		fmt.Fprintf(os.Stderr, "fetch trusted_root.json: %v\n", err)
		os.Exit(1)
	}
	formatted, err := format(data)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v; refusing to overwrite\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(out, formatted, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", out, err)
		os.Exit(1)
	}
	fmt.Printf("wrote %s (%d bytes) from the Sigstore public-good TUF repo\n", out, len(formatted))
}

// format validates a fetched trusted_root.json and normalizes it to indented
// JSON ending in exactly one newline, so re-running on an unchanged upstream
// leaves the vendored file byte-identical (json.Indent keeps trailing
// whitespace, so it is trimmed first).
func format(data []byte) ([]byte, error) {
	// fail loudly rather than vendor a truncated/garbage root.
	if len(data) < 512 || !json.Valid(data) {
		return nil, fmt.Errorf("fetched trusted_root.json looks invalid (%d bytes)", len(data))
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, bytes.TrimSpace(data), "", "  "); err != nil {
		return nil, fmt.Errorf("indent trusted_root.json: %w", err)
	}
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}
