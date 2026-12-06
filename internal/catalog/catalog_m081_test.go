package catalog

import "testing"

func TestCatalog_M081_KeyStringAndStoreLimits(t *testing.T) {
	k := Key{ServerID: "srv", Name: "echo"}
	if k.String() != "srv/echo" {
		t.Fatalf("unexpected Key.String(): %q", k.String())
	}
	st := NewStore(Limits{MaxTools: 5})
	if st.Limits().MaxTools != 5 {
		t.Fatalf("unexpected Store.Limits(): %+v", st.Limits())
	}
	st.MarkStale()
	if snap := st.Snapshot(); !snap.Stale {
		t.Fatalf("expected Snapshot.Stale=true after MarkStale")
	}
}
