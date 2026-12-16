package checks

import (
	"slices"
	"testing"
)

func TestOptInChecksAreNotDefault(t *testing.T) {
	t.Parallel()

	for _, check := range OptInChecks {
		for _, name := range []string{"ALL", "offline", "fatal"} {
			if slices.Contains(CollectionFromName(name).Checks, check) {
				t.Errorf("opt-in check %s is in the %s collection", check.Code, name)
			}
		}
		if FromCode(check.Code) != check {
			t.Errorf("FromCode(%q) doesn't find the opt-in check", check.Code)
		}
		if FromName(check.Name) != check {
			t.Errorf("FromName(%q) doesn't find the opt-in check", check.Name)
		}
	}
}
