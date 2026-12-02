package sandbox

import "testing"

// BenchmarkProfileDecodeValidateDigest measures the pre-dispatch cost of the strict profile path:
// decoding, validating and canonicalising a profile before any kernel call is made.
func BenchmarkProfileDecodeValidateDigest(b *testing.B) {
	profile := validProfile(b)
	encoded, err := EncodeProfile(profile)
	if err != nil {
		b.Fatalf("encode: %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		decoded, derr := Decode(encoded)
		if derr != nil {
			b.Fatalf("decode: %v", derr)
		}
		if verr := decoded.Validate(); verr != nil {
			b.Fatalf("validate: %v", verr)
		}
		if decoded.Digest() == "" {
			b.Fatal("empty digest")
		}
	}
}
