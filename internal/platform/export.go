package platform

import "os"

// UpdateApplyEnv marks an install started by the Windows update task.
const UpdateApplyEnv = "EGRESS_UPDATE_APPLY"

// LogPath is where the debug log lives for this platform.
func LogPath() string { return logPath() }

// SpoolDir is the shared directory for the readiness marker and the pending
// report spool. It is not TempDir on Windows, where that is per-user.
// EGRESS_SPOOL_DIR overrides it so tests can isolate each process from the
// shared system spool on every OS.
func SpoolDir() string {
	if dir := os.Getenv("EGRESS_SPOOL_DIR"); dir != "" {
		return dir
	}
	return spoolDir()
}
