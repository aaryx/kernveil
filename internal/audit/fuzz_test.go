package audit

import (
	"testing"
)

// FuzzDecodeRecord exercises the pure record decoder without filesystem overhead.
// This replaces the previous 22-iteration filesystem-bound audit fuzz loop.
func FuzzDecodeRecord(f *testing.F) {
	f.Add([]byte(`{"schema_version":1,"sequence":1,"event_id":"a","session_id":"s","timestamp_utc":"t","action_category":"c","target_identity":"x","decision":"DENY","reason_code":"R","outcome":"DENIED","mode":"GATEWAY","prev_hash":"00","record_hash":"00"}`))
	f.Add([]byte(`{"schema_version":2,"sequence":1,"event_id":"a","session_id":"s","timestamp_utc":"t","action_category":"c","target_identity":"x","decision":"ALLOW","reason_code":"R","outcome":"OK","mode":"GATEWAY","tool_fingerprint":"ff","catalog_generation":3,"trust_state":"TRUSTED","prev_hash":"00","record_hash":"00"}`))
	f.Add([]byte(`{"schema_version":3,"sequence":1,"event_id":"a","session_id":"s","timestamp_utc":"t","action_category":"c","target_identity":"x","decision":"ALLOW","reason_code":"R","outcome":"CAPABILITY_CLAIMED","mode":"GATEWAY","key_id":"kvk-11","capability_id":"kvc-11","approval_id":"kva-11","action_digest":"aa","prev_hash":"00","record_hash":"00"}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`not json`))
	f.Fuzz(func(t *testing.T, line []byte) {
		rec, err := DecodeRecord(line)
		if err != nil {
			return
		}
		if !ValidSchemaVersion(rec.SchemaVersion) {
			t.Fatalf("decoder accepted unsupported schema %d", rec.SchemaVersion)
		}
		// Validation must never panic on decoded attacker-controlled input.
		_ = ValidateRecord(rec, rec.Sequence, rec.PrevHash)
		_ = validateRecordRoundTrip(t, rec)
	})
}

func validateRecordRoundTrip(t *testing.T, rec Record) error {
	t.Helper()
	// Hash computation must be deterministic for the same record.
	a, errA := computeRecordHash(rec)
	b, errB := computeRecordHash(rec)
	if (errA == nil) != (errB == nil) || a != b {
		t.Fatalf("non-deterministic record hashing")
	}
	return errA
}
