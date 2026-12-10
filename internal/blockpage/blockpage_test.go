package blockpage

import (
	"strings"
	"testing"
)

// The filter lab: one fixture per page shape a network can serve. Only a real
// filter page may be named; an origin WAF, a captive portal, a maintenance page
// and an ordinary site must all be left alone.
func TestSignatureFixtures(t *testing.T) {
	fortigate := `<html><head><title>Web Filter Violation</title></head><body>` +
		`<h1>FortiGuard Intrusion Prevention - Access Blocked</h1><h3>Web Page Blocked</h3>` +
		`<a href="https://globalurl.fortinet.net/rate/submit.php?id=1">re-evaluate</a></body></html>`
	deepFortigate := strings.Repeat(" ", 12000) + fortigate
	cases := []struct {
		name     string
		status   int
		title    string
		body     string
		location string
		want     string
	}{
		{"fortigate 403", 403, "Web Filter Violation", fortigate, "", "fortigate"},
		{"fortigate 200 deep title", 200, "Web Filter Violation", deepFortigate, "", "fortigate"},
		{"fortigate redirect", 302, "", "", "https://blocked.fortinet.com/blocked", "fortigate"},
		{"cisco umbrella", 403, "Blocked by Umbrella", `<a href="https://policy.cisco.com/x">policy</a>`, "", "cisco-umbrella"},
		// An origin WAF is not a network filter.
		{"cloudflare waf", 403, "Attention Required! | Cloudflare", "Sorry, you have been blocked", "", ""},
		{"cloudflare challenge", 200, "Just a moment...", "Checking your browser", "", ""},
		// A captive portal is not a filter.
		{"captive portal", 200, "Sign in to the network", "<form>Wi-Fi password</form>", "", ""},
		// A vendor's name in prose is not a block page.
		{"article about fortinet", 200, "Why FortiGuard blocks sites", "Fortinet and FortiGuard explained", "", ""},
		// A vendor status that is not a refusal is not a block page.
		{"fortinet maintenance", 503, "Maintenance", "Fortinet is updating this service", "", ""},
		{"ordinary site", 200, "Example Domain", "<p>hello</p>", "", ""},
	}
	for _, tc := range cases {
		if got := SignatureWithLocation(tc.status, tc.title, tc.body, tc.location); got != tc.want {
			t.Errorf("%s: signature = %q, want %q", tc.name, got, tc.want)
		}
	}
}
