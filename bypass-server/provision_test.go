package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func claimTestServer(t *testing.T) *server {
	t.Helper()
	state := t.TempDir()
	for _, dir := range []string{state, filepath.Join(state, "applications"), filepath.Join(state, "binaries")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(state, "binaries", "egress-test.exe"), []byte("installer-bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	id := "0123456789abcdef"
	app := application{
		ID: id, Name: "Claim Test", OS: "windows", Arch: "amd64",
		ClaimHash: hashClaim("secret-claim-key-0000000000000000"),
		Reviewed:  true, Created: time.Now().UTC().Format(time.RFC3339),
	}
	data, _ := json.MarshalIndent(app, "", "  ")
	if err := os.WriteFile(filepath.Join(state, "applications", id+".json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	return &server{
		state: state, token: "test-token",
		fails: map[string][]time.Time{}, applys: map[string][]time.Time{},
		reports: map[string][]time.Time{},
	}
}

func bearerPost(path string, form url.Values) *http.Request {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Authorization", "Bearer test-token")
	r.RemoteAddr = "127.0.0.1:1"
	return r
}

// TestSetupArchiveCountsTheDownload proves the approval archive records that
// it was fetched. Approval hands out the generic installer through this route,
// so the per-login download counter on the Logins page stays empty and cannot
// answer whether the applicant actually received the file.
func TestSetupArchiveCountsTheDownload(t *testing.T) {
	s := claimTestServer(t)
	if err := os.WriteFile(filepath.Join(s.state, "binaries", "egress-windows-amd64-0.0.1.exe"),
		[]byte("generic-installer"), 0600); err != nil {
		t.Fatal(err)
	}
	app, ok := s.applicationByID("0123456789abcdef")
	if !ok {
		t.Fatal("missing test application")
	}
	claim := "0123456789abcdef0123456789abcdef"
	app.Reviewed = true
	app.ClaimHash = hashClaim(claim)
	app.DeviceID = "d-11112222"
	app.EnrollToken = "abcdef0123456789abcdef0123456789"
	if err := s.saveApplication(&app); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	url := "/setup/0123456789abcdef.zip?key=" + claim
	s.setupArchive(rec, httptest.NewRequest(http.MethodGet, url, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("setup archive = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}

	after, _ := s.applicationByID("0123456789abcdef")
	if after.SetupDownloads != 1 {
		t.Errorf("setup downloads = %d, want 1", after.SetupDownloads)
	}
	if after.SetupDownloaded == "" {
		t.Error("setup download time not recorded")
	}
}

func TestReissueRotatesInviteOnTheSameApplication(t *testing.T) {
	s := claimTestServer(t)
	t.Setenv("BYPASS_GENERIC_WINDOWS", filepath.Join(s.state, "binaries", "egress-test.exe"))
	id := "0123456789abcdef"
	app, ok := s.applicationByID(id)
	if !ok {
		t.Fatal("missing test application")
	}
	if err := s.provisionApplication(&app); err != nil {
		t.Fatalf("provision: %v", err)
	}
	first := app.EnrollToken
	if first == "" || app.DeviceID == "" {
		t.Fatalf("no invite issued: %+v", app)
	}
	if err := s.reissueApplication(&app); err != nil {
		t.Fatalf("reissue: %v", err)
	}
	if app.EnrollToken == first {
		t.Fatal("reissue kept the old token")
	}
	reg, err := loadDevices(s.devicesPath())
	if err != nil {
		t.Fatal(err)
	}
	if len(reg.Devices) != 2 {
		t.Fatalf("devices = %d, want the old invite plus the new one", len(reg.Devices))
	}
	for _, d := range reg.Devices {
		if d.Label != app.Name || d.Status != "issued" {
			t.Fatalf("unexpected invite %+v", d)
		}
	}
}

func TestLinuxApplicantsGetTheLinuxInstaller(t *testing.T) {
	s := claimTestServer(t)
	app, _ := s.applicationByID("0123456789abcdef")
	app.OS, app.Arch = "linux", "amd64"
	app.ClaimHash = hashClaim("0123456789abcdef0123456789abcdef")
	if err := s.provisionApplication(&app); err == nil {
		t.Fatal("approved with no Linux installer available")
	}
	if err := os.WriteFile(filepath.Join(s.state, "binaries", "egress-linux-amd64-0.0.1"), []byte("elf"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.provisionApplication(&app); err != nil {
		t.Fatal(err)
	}
	if err := s.saveApplication(&app); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.setupArchive(w, httptest.NewRequest(http.MethodGet, "/setup/"+app.ID+".zip?key=0123456789abcdef0123456789abcdef", nil))
	zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatalf("setup = %d: %v", w.Code, err)
	}
	modes := map[string]os.FileMode{}
	for _, f := range zr.File {
		modes[f.Name] = f.Mode()
	}
	if modes["egress"].Perm() != 0755 || modes["enroll.txt"] == 0 {
		t.Fatalf("archive = %v", modes)
	}
	app.OS, app.DeviceID = "darwin", ""
	if err := s.provisionApplication(&app); err == nil {
		t.Fatal("macOS has no installer and must not be approved with another one")
	}
}
