package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

// signAs authenticates r with the relay credential of the device holding key,
// issuing one first when the test registry has none. An unknown key leaves the
// request anonymous.
func signAs(t *testing.T, s *server, r *http.Request, key string) {
	t.Helper()
	path := filepath.Join(s.state, "relay-auth")
	t.Setenv("BYPASS_RELAY_AUTH", path)
	reg, err := loadDevices(s.devicesPath())
	if err != nil {
		t.Fatal(err)
	}
	users := map[string]string{}
	for i := range reg.Devices {
		d := &reg.Devices[i]
		if d.RelayUser == "" {
			d.RelayUser = "relay-" + d.ID
		}
		users[d.RelayUser] = "pass-" + d.ID
		if key != "" && d.PubKey == key {
			r.SetBasicAuth(d.RelayUser, users[d.RelayUser])
		}
	}
	if err := saveDevices(s.devicesPath(), reg); err != nil {
		t.Fatal(err)
	}
	if err := writeRelayAuth(path, users); err != nil {
		t.Fatal(err)
	}
}

func TestPublicKeyCannotAuthenticateAWrite(t *testing.T) {
	s := peersTestServer(t, device{ID: "d-1", PubKey: testRelayKey, IP: "10.88.0.20", Status: "bound"})
	r := httptest.NewRequest(http.MethodPost, "/api/derp-key?k="+url.QueryEscape(testRelayKey),
		strings.NewReader(`{"pubkey":"`+testRelayKey+`"}`))
	w := httptest.NewRecorder()
	s.apiDerpKey(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("write with a public key = %d, want 401", w.Code)
	}
	reg, _ := loadDevices(s.devicesPath())
	if reg.Devices[0].DerpPubKey != "" {
		t.Fatal("relay key was replaced")
	}
}

const testRelayKey = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="

func adminPost(s *server, path string, form url.Values, csrf bool) *http.Request {
	cookie := s.mintSession()
	if csrf {
		probe := httptest.NewRequest(http.MethodGet, path, nil)
		probe.AddCookie(cookie)
		form.Set("csrf", s.csrfToken(probe))
	}
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	return r
}

func TestAdminDevicesRequiresCSRF(t *testing.T) {
	s := peersTestServer(t, device{ID: "d-1", Status: "issued"})
	s.token = "secret"
	for _, csrf := range []bool{false, true} {
		w := httptest.NewRecorder()
		s.adminDevices(w, adminPost(s, "/admin/devices", url.Values{"action": {"revoke"}, "id": {"d-1"}}, csrf))
		reg, _ := loadDevices(s.devicesPath())
		if csrf && (w.Code != http.StatusOK || len(reg.Devices) != 0) {
			t.Fatalf("valid revoke = %d, %d devices left", w.Code, len(reg.Devices))
		}
		if !csrf && (w.Code != http.StatusForbidden || len(reg.Devices) != 1) {
			t.Fatalf("revoke without csrf = %d, %d devices left", w.Code, len(reg.Devices))
		}
	}
	w := httptest.NewRecorder()
	s.adminDevices(w, adminPost(s, "/admin/devices", url.Values{"action": {"invite"}, "label": {"new"}}, true))
	reg, _ := loadDevices(s.devicesPath())
	if len(reg.Devices) != 1 || !strings.Contains(w.Body.String(), "New invite token") {
		t.Fatalf("invite = %d, devices %+v", w.Code, reg.Devices)
	}
	if forms, tokens := strings.Count(w.Body.String(), `<form method="post"`), strings.Count(w.Body.String(), `name="csrf"`); forms != tokens {
		t.Fatalf("%d forms but %d csrf fields", forms, tokens)
	}
}

func TestAdminExitsRequiresCSRF(t *testing.T) {
	s := &server{state: t.TempDir(), token: "secret"}
	path := filepath.Join(s.state, "exits.json")
	t.Setenv("EGRESS_EXIT_REGISTRY", path)
	if err := saveExitRegistry(path, exitRegistry{Exits: []exitEntry{{ID: "hestia", Enabled: true}}}); err != nil {
		t.Fatal(err)
	}
	for _, csrf := range []bool{false, true} {
		w := httptest.NewRecorder()
		s.adminExits(w, adminPost(s, "/admin/exits", url.Values{"action": {"disable"}, "id": {"hestia"}}, csrf))
		reg, _ := loadExitRegistry(path)
		if reg.Exits[0].Enabled == csrf {
			t.Fatalf("csrf=%v: HTTP %d, enabled=%v", csrf, w.Code, reg.Exits[0].Enabled)
		}
	}
}

func TestInvitedApplicationNeedsNoLegacyBuild(t *testing.T) {
	if !needsLegacyBuild(application{Reviewed: true}) {
		t.Fatal("a reviewed application with no invite must be offered")
	}
	if needsLegacyBuild(application{Reviewed: true, DeviceID: "d-1"}) {
		t.Fatal("an application with an invite must not be offered")
	}
}
