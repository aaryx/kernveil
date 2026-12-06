package typosquat

import "testing"

func TestTyposquat_M081_HomoglyphDelimiterShadowAndUnique(t *testing.T) {
	// Non-ASCII homoglyph triggers NON_ASCII_HOMOGLYPH and RiskHigh.
	rep := Evaluate("pypi", "requ\u0435sts", Options{})
	if rep.RiskLevel != RiskHigh {
		t.Fatalf("expected RiskHigh on Cyrillic homoglyph, got %+v", rep)
	}

	// Delimiter collision triggers DELIMITER_COLLISION (req_uests vs requests).
	repDelim := Evaluate("pypi", "req_uests", Options{})
	if repDelim.RiskLevel != RiskHigh || repDelim.ClosestMatch != "requests" {
		t.Fatalf("expected DELIMITER_COLLISION match to requests, got %+v", repDelim)
	}

	// Scoped target shadow (@evil/lodash vs lodash).
	repScope := Evaluate("npm", "@evil/lodash", Options{})
	if repScope.RiskLevel != RiskHigh || repScope.ClosestMatch != "lodash" {
		t.Fatalf("expected SCOPED_TARGET_SHADOW match to lodash, got %+v", repScope)
	}

	// Exact corpus match returns baseline explanation with RiskNone.
	repExact := Evaluate("pypi", "requests", Options{})
	if repExact.RiskLevel != RiskNone || repExact.Explanation == "" {
		t.Fatalf("expected clean baseline match, got %+v", repExact)
	}

	// appendUnique deduplicates repeated signal strings cleanly.
	got := appendUnique([]string{"A"}, "A")
	if len(got) != 1 {
		t.Fatalf("expected appendUnique to deduplicate, got %v", got)
	}
	got = appendUnique(got, "B")
	if len(got) != 2 || got[1] != "B" {
		t.Fatalf("expected appendUnique to append new value, got %v", got)
	}
}
