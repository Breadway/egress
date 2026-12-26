package main

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Approval now prepares the installer: an invite is issued automatically and
// the applicant's status page hands them a ready-to-run setup archive. No key
// is built per person and nothing has to be provisioned by hand.

const appCookieName = "bp_app"

func requestIsHTTPS(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// rememberApplication lets the browser reopen the status page without the
// secret link. The cookie holds the same claim the link does, is HttpOnly, and
// is scoped to this site.
func (s *server) rememberApplication(w http.ResponseWriter, r *http.Request, app *application, claim string) {
	http.SetCookie(w, &http.Cookie{
		Name:     appCookieName,
		Value:    app.ID + "." + claim,
		Path:     "/",
		HttpOnly: true,
		Secure:   requestIsHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   90 * 24 * 60 * 60,
	})
}

// applicationForRequest finds the application from the link or the cookie.
func (s *server) applicationForRequest(r *http.Request) (*application, bool) {
	if app, ok := s.loadApplication(r.URL.Query().Get("app"), r.URL.Query().Get("key")); ok {
		return app, true
	}
	cookie, err := r.Cookie(appCookieName)
	if err != nil {
		return nil, false
	}
	id, claim, ok := strings.Cut(cookie.Value, ".")
	if !ok {
		return nil, false
	}
	return s.loadApplication(id, claim)
}

// provisionApplication issues the device invite that the status page turns
// into a setup archive. Idempotent.
func (s *server) provisionApplication(app *application) error {
	if app.DeviceID != "" {
		return nil
	}
	return s.issueApplicationDevice(app)
}

// reissueApplication replaces the invite on the same application. The status
// link and cookie stay valid, but the next archive carries a fresh one-time
// token and the current installer.
func (s *server) reissueApplication(app *application) error {
	return s.issueApplicationDevice(app)
}

func (s *server) issueApplicationDevice(app *application) error {
	if _, ok := s.genericInstaller(app.OS); !ok {
		return fmt.Errorf("no shared installer for %s in the binaries directory", osLabel(app.OS, app.Arch))
	}
	token, err := newToken()
	if err != nil {
		return err
	}
	raw := make([]byte, 4)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	id := "d-" + hex.EncodeToString(raw)
	now := time.Now().UTC()
	s.devicesMu.Lock()
	reg, err := loadDevices(s.devicesPath())
	if err != nil {
		s.devicesMu.Unlock()
		return err
	}
	reg.Devices = append(reg.Devices, device{
		ID:        id,
		Label:     app.Name,
		TokenHash: hashToken(token),
		Status:    "issued",
		Created:   now.Format(time.RFC3339),
		Expires:   now.Add(enrollValidHours * time.Hour).Format(time.RFC3339),
	})
	err = saveDevices(s.devicesPath(), reg)
	s.devicesMu.Unlock()
	if err != nil {
		return err
	}
	app.DeviceID = id
	app.EnrollToken = token
	app.ProvisionedAt = now.Format(time.RFC3339)
	return nil
}

// genericInstaller is the shared build that approved applicants for one OS
// download. It carries no identity; the device enrolls on first run.
func (s *server) genericInstaller(goos string) (string, bool) {
	pattern := "egress-windows-amd64-*.exe"
	switch goos {
	case "", "windows":
		if p := strings.TrimSpace(os.Getenv("BYPASS_GENERIC_WINDOWS")); p != "" {
			_, err := os.Stat(p)
			return p, err == nil
		}
	case "linux":
		pattern = "egress-linux-amd64-*"
	default:
		return "", false
	}
	matches, _ := filepath.Glob(filepath.Join(s.state, "binaries", pattern))
	newest, at := "", time.Time{}
	for _, path := range matches {
		if info, err := os.Stat(path); err == nil && (newest == "" || info.ModTime().After(at)) {
			newest, at = path, info.ModTime()
		}
	}
	return newest, newest != ""
}

const windowsSetupGuide = `egress setup

1. Unblock the files first. Windows marks anything downloaded from the
   internet and may refuse to run it with "Access is denied".
   Open PowerShell in this folder and run:
     Get-ChildItem | Unblock-File
2. Right-click egress.exe and choose "Run as administrator".
   If Windows shows "Windows protected your PC", click More info, then
   Run anyway.
3. Leave enroll.txt next to egress.exe. The installer reads it and binds
   this machine once.
4. Wait about a minute, then check the tray for the egress icon.

Installer SHA-256, so you can tell a damaged download from a blocked one:
  %x
  Check it with: Get-FileHash .\egress.exe -Algorithm SHA256

Token: %s
Application: %s

The token works once. If this install fails, ask for a new invite.
`

const linuxSetupGuide = `egress setup

1. Open a terminal in this folder and run:
     chmod +x egress
     sudo ./egress install
2. Leave enroll.txt next to egress. The installer reads it and binds this
   machine once.
3. Check it with: sudo egress verify

It needs a 64-bit Intel or AMD machine with systemd. wireguard-tools is
installed with your package manager if it is missing.

Installer SHA-256, so you can tell a damaged download from a blocked one:
  %x
  Check it with: sha256sum egress

Token: %s
Application: %s

The token works once. If this install fails, ask for a new invite.
`

// setupArchive serves the installer, the one-time token and instructions as a
// single download, gated by the application's claim or cookie.
func (s *server) setupArchive(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	name := strings.TrimPrefix(r.URL.Path, "/setup/")
	id := strings.TrimSuffix(name, ".zip")
	if !strings.HasSuffix(name, ".zip") || !validID.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	app, ok := s.loadApplication(id, r.URL.Query().Get("key"))
	if !ok {
		if cookie, err := r.Cookie(appCookieName); err == nil {
			cid, claim, cut := strings.Cut(cookie.Value, ".")
			if cut && cid == id {
				app, ok = s.loadApplication(cid, claim)
			}
		}
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	if !app.Reviewed || app.DeviceID == "" || app.EnrollToken == "" {
		http.Error(w, "the installer is still being prepared", http.StatusConflict)
		return
	}
	exePath, ok := s.genericInstaller(app.OS)
	if !ok {
		http.Error(w, "no installer is available right now", http.StatusServiceUnavailable)
		return
	}
	exe, err := os.ReadFile(exePath)
	if err != nil {
		http.Error(w, "could not read the installer", http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name string, mode os.FileMode, data []byte) error {
		header := &zip.FileHeader{Name: name, Method: zip.Deflate}
		header.SetMode(mode)
		f, err := zw.CreateHeader(header)
		if err != nil {
			return err
		}
		_, err = f.Write(data)
		return err
	}
	exeName, guide := "egress.exe", windowsSetupGuide
	if app.OS == "linux" {
		exeName, guide = "egress", linuxSetupGuide
	}
	if err := add(exeName, 0755, exe); err != nil {
		http.Error(w, "could not build the archive", http.StatusInternalServerError)
		return
	}
	if err := add("enroll.txt", 0600, []byte(app.EnrollToken+"\n")); err != nil {
		http.Error(w, "could not build the archive", http.StatusInternalServerError)
		return
	}
	sum := sha256.Sum256(exe)
	instructions := fmt.Sprintf(guide, sum, app.EnrollToken, app.Name)
	if err := add("README.txt", 0644, []byte(instructions)); err != nil {
		http.Error(w, "could not build the archive", http.StatusInternalServerError)
		return
	}
	if err := zw.Close(); err != nil {
		http.Error(w, "could not build the archive", http.StatusInternalServerError)
		return
	}
	// Record it before serving: a browser that starts the download and closes
	// the connection still counts, which matches what the admin needs to know
	// (was it fetched at all), not a byte count.
	s.appsMu.Lock()
	if fresh, ok := s.applicationByID(app.ID); ok {
		fresh.SetupDownloads++
		fresh.SetupDownloaded = time.Now().UTC().Format(time.RFC3339)
		if err := s.saveApplication(&fresh); err != nil {
			log.Printf("setup: could not record the download for %s: %v", app.ID, err)
		}
		app = &fresh
	}
	s.appsMu.Unlock()
	log.Printf("setup: application %s from %s downloaded the setup archive (%d total)", app.ID, clientIP(r), app.SetupDownloads)
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="egress-setup.zip"`)
	_, _ = w.Write(buf.Bytes())
}

// deviceStatuses maps a device id to its registry status.
func (s *server) deviceStatuses() map[string]string {
	out := map[string]string{}
	s.devicesMu.Lock()
	reg, err := loadDevices(s.devicesPath())
	s.devicesMu.Unlock()
	if err != nil {
		return out
	}
	for _, d := range reg.Devices {
		out[d.ID] = d.Status
	}
	return out
}

// deviceCounts returns bound and still-open invites.
func (s *server) deviceCounts() (bound, issued int) {
	s.devicesMu.Lock()
	reg, err := loadDevices(s.devicesPath())
	s.devicesMu.Unlock()
	if err != nil {
		return 0, 0
	}
	for _, d := range reg.Devices {
		if d.Status == "bound" {
			bound++
		} else {
			issued++
		}
	}
	return bound, issued
}
