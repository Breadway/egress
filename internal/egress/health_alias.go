package egress

import (
	"egress/internal/core"
	"egress/internal/health"
)

// Aliases keep the health package's plumbing reachable from the egress
// package without qualifying every call, and give tests a single seam to
// substitute behavior.
type checkResults = health.Results
type deviceIdentity = health.DeviceIdentity

var (
	runChecks            = health.RunChecks
	verifyAll            = health.VerifyAll
	verifyAllWithin      = health.VerifyAllWithin
	tunnelConvergeWindow = health.TunnelConvergeWindow
	describeSplit        = health.DescribeSplit
	describeBrowserPath  = health.DescribeBrowserPath
	buildReport          = health.BuildReport
	sendReport           = health.SendReport
	spoolReport          = health.SpoolReport
	checkSupervisorLive  = health.CheckSupervisorLive
	checkSystemDNS       = health.CheckSystemDNS
	readyMarkerMaxAge    = health.ReadyMarkerMaxAge
	flushPendingReport   = health.FlushPendingReport
	loadDeviceIdentity   = health.LoadDeviceIdentity
	saveDeviceIdentity   = health.SaveDeviceIdentity
	removeReadyMarker    = health.RemoveReadyMarker
	writeReadyMarker     = health.WriteReadyMarker
	writeDiagnose        = health.WriteDiagnose
)

var _ = core.BuildVersion
