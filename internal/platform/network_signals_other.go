//go:build !linux && !windows && !darwin

package platform

// ReadLinkSignals is a best-effort fallback on unsupported platforms.
func ReadLinkSignals(string, string) LinkSignals {
	return LinkSignals{}
}

// ReadNetworkSignals is a best-effort fallback on unsupported platforms.
func ReadNetworkSignals(iface, gateway string) NetworkSignals {
	return NetworkSignals{
		GatewayIP: gateway,
		Subnet:    interfaceSubnet(iface),
		Captive:   captiveFingerprint(),
	}
}
