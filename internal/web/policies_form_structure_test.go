package web_test

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The policy form shows one "fields-<type>" section per policy type and toggles them by id.
// A bad merge once pasted the start of the network section inside the firewall section's
// <select>, which left NETWORK_PROFILE with no visible fields and leaked Wi-Fi inputs into
// the firewall form. This test checks the markup structure the toggle script depends on.
func TestPoliciesTemplate_FormSectionsAreWellFormed(t *testing.T) {
	raw, err := os.ReadFile("templates/policies.html")
	if err != nil {
		t.Fatal(err)
	}
	src := regexp.MustCompile(`(?s)<script\b.*?</script>`).ReplaceAllString(string(raw), "")

	// Element ids must be unique: getElementById returns only the first match.
	seen := map[string]int{}
	for _, m := range regexp.MustCompile(`\sid="([^"{}]+)"`).FindAllStringSubmatch(src, -1) {
		seen[m[1]]++
	}
	for id, n := range seen {
		if n > 1 {
			t.Errorf("id %q appears %d times", id, n)
		}
	}

	tag := regexp.MustCompile(`<(/?)(div|select)\b([^>]*)>`)
	idAttr := regexp.MustCompile(`\sid="([^"]+)"`)
	type open struct{ name, id string }
	var stack []open
	inSelect := false
	sections := 0
	for _, m := range tag.FindAllStringSubmatch(src, -1) {
		closing, name, attrs := m[1] == "/", m[2], m[3]
		switch {
		case name == "select" && !closing:
			inSelect = true
		case name == "select" && closing:
			inSelect = false
		case name == "div" && !closing:
			id := ""
			if im := idAttr.FindStringSubmatch(attrs); im != nil {
				id = im[1]
			}
			if inSelect {
				t.Errorf("<div id=%q> opens inside an unclosed <select>", id)
			}
			if strings.HasPrefix(id, "fields-") {
				sections++
				for _, o := range stack {
					if strings.HasPrefix(o.id, "fields-") {
						t.Errorf("section %q is nested inside section %q", id, o.id)
					}
				}
			}
			stack = append(stack, open{name, id})
		case name == "div" && closing:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	if sections < 10 {
		t.Fatalf("found only %d fields-* sections; the scanner is not seeing the form", sections)
	}
	for _, want := range []string{"fields-firewall", "fields-network"} {
		if seen[want] != 1 {
			t.Errorf("section %q should appear exactly once, got %d", want, seen[want])
		}
	}
}
