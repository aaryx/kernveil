package sandbox

import (
	"testing"
)

// FuzzProfileDecode asserts the two properties the strict profile parser must never violate:
// arbitrary bytes never panic, and anything that decodes, validates and re-encodes must keep a
// stable canonical digest. A digest that changes across a round trip would silently invalidate
// the authorization recorded in the audit journal.
func FuzzProfileDecode(f *testing.F) {
	seeds := []string{
		`{}`,
		`{"schema_version":1}`,
		`{"schema_version":1,"schema_version":1}`,
		`{"mode":"CONFINED"}`,
		`{"mode":"con","schema_version":1}`,
		`{"schema_version":1,"mode":"CONFINED","read_roots":["/"]}`,
		`{"schema_version":1,"mode":"CONFINED","write_roots":["/"]}`,
		`{"schema_version":1,"mode":"CONFINED","allowed_executables":[]}`,
		`{"schema_version":2,"mode":"CONFINED"}`,
		`null`,
		`[]`,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Decode(data)
		if err != nil {
			return
		}
		if err := p.Validate(); err != nil {
			return
		}
		digest := p.Digest()
		if digest == "" {
			t.Fatal("validated profile produced an empty digest")
		}
		encoded, err := EncodeProfile(p)
		if err != nil {
			t.Fatalf("encode after successful decode failed: %v", err)
		}
		again, err := Decode(encoded)
		if err != nil {
			t.Fatalf("re-decode of canonical encoding failed: %v", err)
		}
		if got := again.Digest(); got != digest {
			t.Fatalf("digest changed across canonical round trip: %s != %s", got, digest)
		}
	})
}
