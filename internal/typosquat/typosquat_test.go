package typosquat

import (
	"testing"
)

func TestEvaluate_DetectsTranspositionConfusableComboAndSafeBaseline(t *testing.T) {
	// 1. Adjacent transposition ("reqeusts" vs "requests") -> HIGH, edit distance 1.
	rep := Evaluate("pypi", "reqeusts", Options{})
	if rep.RiskLevel != RiskHigh || rep.ClosestMatch != "requests" || rep.EditDistance != 1 {
		t.Fatalf("expected HIGH transposition match to requests, got %+v", rep)
	}

	// 2. Scoped npm shadow ("@attacker/lodash" vs "lodash") -> HIGH.
	rep2 := Evaluate("npm", "@attacker/lodash", Options{})
	if rep2.RiskLevel != RiskHigh || rep2.ClosestMatch != "lodash" {
		t.Fatalf("expected HIGH scoped shadow match to lodash, got %+v", rep2)
	}

	// 3. Visual confusable ("1odash" vs "lodash") -> HIGH.
	rep3 := Evaluate("npm", "1odash", Options{})
	if rep3.RiskLevel != RiskHigh {
		t.Fatalf("expected HIGH confusable match for 1odash, got %+v", rep3)
	}

	// 4. Combo-squatting ("requests-official" vs "requests") -> MEDIUM+.
	rep4 := Evaluate("pypi", "requests-official", Options{})
	if rep4.RiskLevel == RiskNone || rep4.ClosestMatch != "requests" {
		t.Fatalf("expected combo-squat detection, got %+v", rep4)
	}

	// 5. Known baseline target -> NONE.
	rep5 := Evaluate("pypi", "requests", Options{})
	if rep5.RiskLevel != RiskNone {
		t.Fatalf("expected NONE for exact corpus target requests, got %+v", rep5)
	}

	// 6. Custom organization internal package protection.
	rep6 := Evaluate("pypi", "kernveil-c0re", Options{ApprovedNames: []string{"kernveil-core"}})
	if rep6.RiskLevel != RiskHigh || rep6.ClosestMatch != "kernveil-core" {
		t.Fatalf("expected custom corporate name protection hit, got %+v", rep6)
	}
}

func TestEvaluate_BoundsAndPropertySymmetry(t *testing.T) {
	if rep := Evaluate("pypi", "", Options{}); rep.RiskLevel != RiskNone || len(rep.Signals) == 0 {
		t.Fatalf("expected invalid signal for empty name, got %+v", rep)
	}
	if d := damerauLevenshtein("abc", "acb"); d != 1 {
		t.Fatalf("expected Damerau transposition distance 1, got %d", d)
	}
	if d1, d2 := damerauLevenshtein("fastapi", "fastpai"), damerauLevenshtein("fastpai", "fastapi"); d1 != d2 {
		t.Fatalf("distance symmetry violated: %d vs %d", d1, d2)
	}
}

func BenchmarkEvaluate(b *testing.B) {
	opts := Options{ApprovedNames: []string{"internal-sdk", "auth-client"}}
	for i := 0; i < b.N; i++ {
		_ = Evaluate("pypi", "reqeusts", opts)
	}
}
