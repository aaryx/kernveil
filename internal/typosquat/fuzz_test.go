package typosquat

import "testing"

func FuzzEvaluate(f *testing.F) {
	f.Add("pypi", "reqeusts")
	f.Add("npm", "@attacker/lodash")
	f.Add("pypi", "")
	f.Add("npm", "lodash-official")
	f.Fuzz(func(t *testing.T, eco, name string) {
		rep := Evaluate(eco, name, Options{ApprovedNames: []string{"internal-core"}})
		if !rep.Checked {
			t.Fatal("Checked must be true")
		}
		if len(name) > MaxNameLength && rep.RiskLevel != RiskNone {
			t.Fatalf("oversized name should not match edit distance rules: %+v", rep)
		}
	})
}
