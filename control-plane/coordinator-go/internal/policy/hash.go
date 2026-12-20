package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
)

// ComputeCanonicalHash produces a deterministic SHA-256 hex digest matching
// Python's json.dumps(data, sort_keys=True, separators=(",", ":")) and Rust's
// canonicalize_json implementation in data-plane/ext-proc-rs.
func ComputeCanonicalHash(raw []byte) (string, error) {
	var parsed any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&parsed); err != nil {
		return "", fmt.Errorf("decode policy json: %w", err)
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(parsed); err != nil {
		return "", fmt.Errorf("encode canonical policy json: %w", err)
	}
	canonical := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// ComputeCanonicalHashFromFile reads a policy bundle file and returns its SHA-256 hash.
func ComputeCanonicalHashFromFile(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read policy file %s: %w", path, err)
	}
	return ComputeCanonicalHash(raw)
}
