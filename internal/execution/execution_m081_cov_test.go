package execution

import "testing"

func TestExecution_M081_RingBufferWrappingAndTruncation(t *testing.T) {
	rb := newRingBuffer(8)
	_, _ = rb.Write([]byte("abcd"))
	_, _ = rb.Write([]byte("ef"))
	if rb.String() != "abcdef" {
		t.Fatalf("unexpected ring buffer content: %q", rb.String())
	}
	// Trigger partial-drop wrap (len=6 + 5 > 8 -> keeps tail 8 bytes).
	_, _ = rb.Write([]byte("ghijk"))
	if rb.String() != "defghijk" {
		t.Fatalf("expected wrapped ring buffer defghijk, got %q", rb.String())
	}
	// Trigger write larger than max capacity (>= r.max).
	_, _ = rb.Write([]byte("0123456789"))
	if rb.String() != "23456789" {
		t.Fatalf("expected truncated tail 23456789, got %q", rb.String())
	}
}
