package protocol

import (
	"bufio"
	"errors"
	"strings"
	"testing"
)

func TestProtocol_M081_OversizedFrameDrainAndInvalidUTF8(t *testing.T) {
	// Oversized line exceeding bufio default 4096 forces bufio.ErrBufferFull loop inside drainLine.
	oversized := strings.Repeat("x", 6000) + "\nnext\n"
	r := bufio.NewReader(strings.NewReader(oversized))
	if _, err := ReadLineBounded(r, 5000); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}
	next, err := ReadLineBounded(r, 5000)
	if err != nil || string(next) != "next" {
		t.Fatalf("expected drained reader to yield next line cleanly, got %q err=%v", string(next), err)
	}
	if _, err := ParseMessage([]byte{0xff, 0xfe}, 64, 8); err == nil {
		t.Fatal("expected UTF-8 validation error")
	}
}
