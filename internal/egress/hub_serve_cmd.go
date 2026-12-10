package egress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

// cmdHub runs the hub side of the DERP fallback. The hub is the WireGuard
// endpoint every client dials, so when a network blocks its public address the
// only way left is to reach it through the relay the clients can already use.
func cmdHub(args []string) error {
	if len(args) == 0 || args[0] != "serve" {
		return errors.New("usage: egress hub serve --derp [flags]")
	}
	return cmdHubServe(args[1:])
}

const (
	hubKeyFile     = "/var/lib/bypass/hub-derp.key"
	hubPubKeyFile  = "/var/lib/bypass/hub-relay-key"
	hubDevicesFile = "/var/lib/bypass/devices.json"
)

func cmdHubServe(args []string) error {
	fs := newFlagSet("hub serve")
	derpMode := fs.Bool("derp", false, "bridge clients to the hub over DERP")
	keyFile := fs.String("key-file", hubKeyFile, "hub relay identity key, created on first use")
	pubFile := fs.String("pub-file", hubPubKeyFile, "file the hub relay public key is published to")
	devicesFile := fs.String("devices", hubDevicesFile, "device registry with each client's relay key")
	target := fs.String("target", "127.0.0.1:7105", "hub WireGuard listener")
	region := fs.String("region", "", "relay region code; defaults to EGRESS_DERP_REGION or syd")
	debug := fs.Bool("debug", false, "trace")
	if err := fs.Parse(args); err != nil {
		return err
	}
	setupLogging(resolveDebug(*debug))
	if !*derpMode {
		return errors.New("only --derp is supported; the hub already listens on its WireGuard port")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runHubDERP(ctx, *keyFile, *pubFile, *devicesFile, *target, *region)
}

// hubClientLink is one relayed client: its DERP key and the local link that
// carries its WireGuard datagrams to the hub listener.
type hubClientLink struct {
	id   string
	link *derpLink
}

func runHubDERP(ctx context.Context, keyFile, pubFile, devicesFile, target, region string) error {
	priv, _, err := loadOrCreateKeyAt(keyFile)
	if err != nil {
		return fmt.Errorf("hub relay key: %w", err)
	}
	transport, err := newDERPTransportWithKeyRegion(appLogger(), priv, false, false, region)
	if err != nil {
		return err
	}
	go transport.Run(ctx)

	// Publish the public key before serving: clients need it to address this
	// bridge, and the control plane serves it from this file.
	pub := transport.PublicKey()
	if err := os.MkdirAll(filepath.Dir(pubFile), 0755); err != nil {
		return err
	}
	tmp := pubFile + ".tmp"
	if err := os.WriteFile(tmp, []byte(pub+"\n"), 0644); err != nil {
		return err
	}
	if err := os.Rename(tmp, pubFile); err != nil {
		return err
	}
	appLogger().Printf("hub: bridging clients over DERP, relay key %x, forwarding to %s", mustDecodePrefix(pub), target)

	links := map[string]*hubClientLink{}
	sync := func() {
		want, err := hubClientKeys(devicesFile)
		if err != nil {
			appLogger().Printf("hub: devices: %v", err)
			return
		}
		for key, link := range links {
			if _, ok := want[key]; !ok {
				link.link.Close()
				delete(links, key)
				appLogger().Printf("hub: dropped relayed client %s", link.id)
			}
		}
		for key, id := range want {
			if _, ok := links[key]; ok {
				continue
			}
			remote, derr := decodeKey(key)
			if derr != nil {
				continue
			}
			link, lerr := transport.AttachDial(remote, target)
			if lerr != nil {
				appLogger().Printf("hub: link for %s: %v", id, lerr)
				continue
			}
			links[key] = &hubClientLink{id: id, link: link}
			appLogger().Printf("hub: relaying for %s over DERP", id)
		}
	}

	sync()
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			for _, link := range links {
				link.link.Close()
			}
			return nil
		case <-tick.C:
			sync()
		}
	}
}

// hubClientKeys reads the bound devices' relay keys. A device that never
// announced one cannot be reached this way, so it is skipped.
func hubClientKeys(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var reg struct {
		Devices []struct {
			ID      string `json:"id"`
			Label   string `json:"label"`
			Status  string `json:"status"`
			DerpKey string `json:"derp_pubkey"`
			IP      string `json:"ip"`
			Role    string `json:"role"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(data, &reg); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, d := range reg.Devices {
		if d.Status != "bound" || d.DerpKey == "" {
			continue
		}
		label := d.Label
		if label == "" {
			label = d.IP
		}
		out[d.DerpKey] = label
	}
	return out, nil
}

func mustDecodePrefix(pub string) []byte {
	raw, err := decodeKey(pub)
	if err != nil {
		return nil
	}
	return raw[:4]
}
