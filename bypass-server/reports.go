package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Device install reports. The client POSTs one at the end of every install
// (and retries a spooled one later); the admin UI shows the latest per peer.
//
// Reports are diagnostic data, not an authenticated channel: the public key
// identifies the device, and anyone can claim any key. The admin matches them
// against enrolled peers and treats them as a hint, not proof.
type deviceReport struct {
	Pubkey   string            `json:"pubkey"`
	OS       string            `json:"os"`
	Arch     string            `json:"arch"`
	IP       string            `json:"ip"`
	Version  string            `json:"version"`
	Status   string            `json:"status"`
	State    string            `json:"state,omitempty"`
	Checks   map[string]string `json:"checks"`
	Error    string            `json:"error"`
	Parked   bool              `json:"parked,omitempty"`
	Diagnose string            `json:"diagnose"`
	Log      string            `json:"log"`
	TS       string            `json:"ts"`
}

type storedReport struct {
	Received string         `json:"received"`
	Report   deviceReport   `json:"report"`
	History  []reportRecord `json:"history,omitempty"`
}

// reportRecord is one past report, newest first, capped when stored.
type reportRecord struct {
	Received string       `json:"received"`
	Report   deviceReport `json:"report"`
}

const (
	reportBodyMax = 128 << 10
	// A report is cheap and rate limiting is only there to bound disk writes.
	// Devices behind one NAT share a bucket, and a retry storm used to exhaust
	// a 20/hour limit for a whole household.
	reportRateMax    = 120
	reportRateWindow = time.Hour
	// maxStoredReports caps the reports directory; pruneReports deletes the
	// oldest first. Enrolled devices number in the tens.
	maxStoredReports = 512
)

// reportSlug maps a public key to a filename without touching the disk with
// base64 padding or slashes.
func reportSlug(pubkey string) string {
	r := strings.NewReplacer("+", "-", "/", "_")
	return strings.TrimRight(r.Replace(pubkey), "=")
}

func (s *server) apiReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.allow(s.reports, clientIP(r), reportRateMax, reportRateWindow) {
		http.Error(w, "too many reports; try again later", http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, reportBodyMax)
	var rep deviceReport
	if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
		http.Error(w, "unreadable", http.StatusBadRequest)
		return
	}
	if !validWireGuardKey(rep.Pubkey) {
		http.Error(w, "bad pubkey", http.StatusBadRequest)
		return
	}
	switch rep.Status {
	case "functional", "partial", "failed":
	default:
		http.Error(w, "bad status", http.StatusBadRequest)
		return
	}
	rep.OS = truncateText(rep.OS, 16)
	rep.Arch = truncateText(rep.Arch, 16)
	rep.IP = truncateText(rep.IP, 64)
	rep.Version = truncateText(rep.Version, 32)
	rep.Error = truncateText(rep.Error, 2048)
	rep.Diagnose = truncateText(rep.Diagnose, 16<<10)
	rep.Log = truncateText(rep.Log, 16<<10)
	rep.TS = truncateText(rep.TS, 64)
	if rep.Checks == nil {
		rep.Checks = map[string]string{}
	}
	clean := map[string]string{}
	for k, v := range rep.Checks {
		if len(clean) >= 16 {
			break
		}
		clean[truncateText(k, 32)] = truncateText(v, 512)
	}
	rep.Checks = clean

	// Reports are accepted only for enrolled peers: anyone can mint a
	// well-shaped key, and without this gate an anonymous client can
	// overwrite any device's health or fill the disk with fresh keys.
	if !s.peerEnrolled(rep.Pubkey) {
		http.Error(w, "unknown device", http.StatusNotFound)
		return
	}

	dir := filepath.Join(s.state, "reports")
	if err := os.MkdirAll(dir, 0700); err != nil {
		http.Error(w, "could not save", http.StatusInternalServerError)
		return
	}
	stored := storedReport{
		Received: time.Now().UTC().Format(time.RFC3339),
		Report:   rep,
	}
	// Keep a short history so a recovered failure does not vanish from the
	// device page the moment the next install succeeds.
	if prev, ok := s.loadReport(rep.Pubkey); ok {
		record := reportRecord{Received: prev.Received, Report: prev.Report}
		stored.History = append([]reportRecord{record}, prev.History...)
		if len(stored.History) > 10 {
			stored.History = stored.History[:10]
		}
	}
	data, err := json.MarshalIndent(stored, "", "  ")
	if err != nil {
		http.Error(w, "could not save", http.StatusInternalServerError)
		return
	}
	tmp := filepath.Join(dir, reportSlug(rep.Pubkey)+".json.new")
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		http.Error(w, "could not save", http.StatusInternalServerError)
		return
	}
	if err := os.Rename(tmp, filepath.Join(dir, reportSlug(rep.Pubkey)+".json")); err != nil {
		_ = os.Remove(tmp)
		http.Error(w, "could not save", http.StatusInternalServerError)
		return
	}
	pruneReports(dir, maxStoredReports)
	w.WriteHeader(http.StatusAccepted)
	fmt.Fprintln(w, "recorded")
}

// peerEnrolled reports whether pubkey belongs to a device this server enrolled.
func (s *server) peerEnrolled(pubkey string) bool {
	if pubkey == "" {
		return false
	}
	s.devicesMu.Lock()
	reg, err := loadDevices(s.devicesPath())
	s.devicesMu.Unlock()
	if err != nil {
		return false
	}
	for _, d := range reg.Devices {
		if d.Status == "bound" && d.PubKey == pubkey {
			return true
		}
	}
	return false
}

// pruneReports caps the stored reports at keep files, deleting the oldest
// first, so the directory cannot grow without bound.
func pruneReports(dir string, keep int) {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) <= keep {
		return
	}
	type aged struct {
		name string
		mod  time.Time
	}
	var files []aged
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		files = append(files, aged{e.Name(), info.ModTime()})
	}
	if len(files) <= keep {
		return
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mod.Before(files[j].mod) })
	for _, f := range files[:len(files)-keep] {
		_ = os.Remove(filepath.Join(dir, f.name))
	}
}

func (s *server) loadReport(pubkey string) (*storedReport, bool) {
	if pubkey == "" {
		return nil, false
	}
	data, err := os.ReadFile(filepath.Join(s.state, "reports", reportSlug(pubkey)+".json"))
	if err != nil {
		return nil, false
	}
	var stored storedReport
	if json.Unmarshal(data, &stored) != nil {
		return nil, false
	}
	return &stored, true
}

// reportPill renders the device status for the logins table.
// effectiveStatus folds the stored status, the error text and the parked flag
// into the state a reader cares about. Older builds graded only their probes,
// so a report can say functional while carrying a setup error.
func effectiveStatus(rep deviceReport) (label, class string) {
	switch {
	case rep.State == "disabled":
		return "disabled", ""
	case rep.Parked:
		return "parked", "new"
	case rep.Status == "failed" || rep.Error != "":
		return "failed", "bad"
	case rep.Status == "partial":
		return "partial", "new"
	case rep.Status == "":
		return "unknown", ""
	default:
		return rep.Status, "ok"
	}
}

// errorSummary returns the first line of an error, shortened for a table cell.
func errorSummary(msg string, limit int) string {
	line := strings.TrimSpace(strings.SplitN(msg, "\n", 2)[0])
	if len(line) <= limit {
		return line
	}
	return strings.TrimSpace(line[:limit]) + "..."
}

func timeAgo(ts string) string {
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return ts
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}

// deviceRow is one enrolled person's device joined with its latest report.
type deviceRow struct {
	Name   string
	Stored *storedReport
	Label  string
}

// staleAfter is how long a healthy device may go without reporting before the
// dashboard treats it as a problem.
const staleAfter = 72 * time.Hour

func (s *server) deviceRows() []deviceRow {
	var rows []deviceRow
	for _, d := range s.loadFleet().devices {
		if d.Status != "bound" || roleOf(d) != "person" {
			continue
		}
		row := deviceRow{Name: d.Label, Label: "no report"}
		if stored, ok := s.loadReport(d.PubKey); ok {
			row.Stored = stored
			row.Label, _ = effectiveStatus(stored.Report)
			seen := stored.Received
			if hb, ok := s.latestHeartbeat(d.PubKey); ok && hb.Last > seen {
				seen = hb.Last
			}
			if row.Label == "functional" && !within(seen, staleAfter) {
				row.Label = "stale"
			}
		}
		rows = append(rows, row)
	}
	return rows
}

func problemText(rep deviceReport) string {
	switch {
	case rep.Parked:
		return "parked, waiting for the next release"
	case rep.Error != "":
		return errorSummary(rep.Error, 90)
	case rep.Status == "failed":
		return "install failed"
	case rep.Status == "partial":
		return "some checks failed"
	case rep.State == "disabled":
		return "disabled by the user"
	}
	return ""
}

// reportHistory renders the recent reports for the device page.
func reportHistory(history []reportRecord) string {
	if len(history) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(`<details class="card"><summary>Earlier reports</summary><div class="table-wrap compact"><table><thead><tr><th>When</th><th>Status</th><th>Build</th><th>Problem</th></tr></thead><tbody>`)
	for i, rec := range history {
		if i >= 10 {
			break
		}
		label, class := effectiveStatus(rec.Report)
		fmt.Fprintf(&b, `<tr><td class="muted">%s</td><td><span class="pill %s">%s</span></td><td>%s</td><td class="problem">%s</td></tr>`,
			esc(timeAgo(rec.Received)), class, esc(label), esc(rec.Report.Version),
			esc(problemText(rec.Report)))
	}
	b.WriteString(`</tbody></table></div></details>`)
	return b.String()
}

// latestReport returns the newest stored report for a device, if any. Reports
// are keyed by public key, so this works for token-enrolled devices that have
// no entry in users.json.
func (s *server) latestReport(pubkey string) (storedReport, bool) {
	if pubkey == "" {
		return storedReport{}, false
	}
	data, err := os.ReadFile(filepath.Join(s.state, "reports", reportSlug(pubkey)+".json"))
	if err != nil {
		return storedReport{}, false
	}
	var r storedReport
	if json.Unmarshal(data, &r) != nil {
		return storedReport{}, false
	}
	return r, true
}

// reportCell renders the last report for a device as a status pill plus build
// and time, or a dash when the device has never called in.
func (s *server) reportCell(pubkey string) string {
	if pubkey == "" {
		return `<span class="muted">&mdash;</span>`
	}
	rep, ok := s.latestReport(pubkey)
	if !ok {
		return `<span class="muted">none</span>`
	}
	class := "ok"
	if rep.Report.Status != "functional" {
		class = "bad"
	}
	return fmt.Sprintf(`<span class="pill %s">%s</span><span class="cell-sub">%s &middot; %s</span>`,
		class, esc(rep.Report.Status), esc(displayTime(rep.Received)), esc(rep.Report.Version))
}
