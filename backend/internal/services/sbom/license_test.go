package sbom

import "testing"

func TestSBOMLicenseAndVersionPolicy(t *testing.T) {
	for _, tc := range []struct{ raw, spdx, risk string }{
		{"mit", "MIT", "low"}, {"GPL-2.0+", "GPL-2.0-or-later", "high"}, {"LGPL-3.0-only", "LGPL-3.0-only", "medium"},
		{"MIT OR GPL-2.0", "MIT OR GPL-2.0-only", "low"}, {"(MIT OR GPL-2.0-only) AND MPL-2.0", "(MIT OR GPL-2.0-only) AND MPL-2.0", "medium"},
		{"MIT OR BSD-3-Clause AND GPL-3.0-only", "MIT OR BSD-3-Clause AND GPL-3.0-only", "low"},
		{"GPL-2.0-only WITH Classpath-exception-2.0", "GPL-2.0-only WITH Classpath-exception-2.0", "high"},
		{"unknown", "UNKNOWN", "unknown"}, {"MIT OR", "UNKNOWN", "unknown"}, {"", "UNKNOWN", "unknown"},
		{"MPL 2.0 or EPL 1.0", "MPL-2.0 OR EPL-1.0", "medium"},
		{"https://www.apache.org/licenses/LICENSE-2.0.txt", "Apache-2.0", "low"},
		{"https://spdx.org/licenses/AGPL-3.0-only.html", "AGPL-3.0-only", "high"},
		{"https://example.org/licenses/MIT.html", "UNKNOWN", "unknown"},
	} {
		id, risk := (Policy{}).Classify(tc.raw)
		if id != tc.spdx || risk != tc.risk {
			t.Errorf("%s = %s %s", tc.raw, id, risk)
		}
	}
	p := Policy{Deny: []string{"MIT"}}
	if _, _, risk := (Policy{}).ClassifyList([]string{"GPL-3.0-only", "vendor agreement"}); risk != "high" {
		t.Fatal(risk)
	}
	if _, risk := p.Classify("MIT OR LGPL-3.0-only"); risk != "medium" {
		t.Fatal(risk)
	}
	order := []string{"0.3.0", "2.0.0-alpha", "2.0.0-alpha.1", "2.0.0-alpha.10", "2.0.0-alpha.beta", "2.0.0-beta", "2.0.0", "2.0.10", "2.12.0", "10.0.0"}
	for i := 1; i < len(order); i++ {
		if VersionKey(order[i-1]) >= VersionKey(order[i]) {
			t.Fatalf("wrong order %s %s", order[i-1], order[i])
		}
	}
	if _, err := ParseRange(">=2.0.0, <2.15.0"); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRange(">=2.x"); err == nil {
		t.Fatal("invalid range accepted")
	}
}
