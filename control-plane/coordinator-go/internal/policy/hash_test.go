package policy

import "testing"

func TestComputeCanonicalHashDeterministic(t *testing.T) {
	a := []byte(`{"b": 2, "a": {"d": true, "c": "hello"}}`)
	b := []byte(`{
		"a": { "c": "hello", "d": true },
		"b": 2
	}`)

	ha, err := ComputeCanonicalHash(a)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	hb, err := ComputeCanonicalHash(b)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ha != hb {
		t.Fatalf("expected identical canonical hashes, got %s vs %s", ha, hb)
	}
}
