package egress

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"egress/internal/exitroute"
)

// cmdRelayNAT renders the hub's relay DNAT rules from the router's state.
func cmdRelayNAT(args []string) error {
	if len(args) == 0 || args[0] != "render" {
		return errors.New("usage: egress relay-nat render [flags]")
	}
	fs := newFlagSet("relay-nat render")
	statusPath := fs.String("status", "/var/lib/egress-exit/status.json", "exit router status with the prefix assignments")
	registryPath := fs.String("registry", "/var/lib/bypass/exits.json", "exit registry with each exit's tunnel address")
	out := fs.String("out", "", "write the rules here instead of stdout")
	dev := fs.String("dev", "wg0", "hub interface")
	subnet := fs.String("subnet", "10.88.0.0/24", "client subnet")
	fakeIP := fs.String("fake-ip", "10.88.0.254", "resolver address for intercepted names")
	port := fs.Int("port", 7106, "exit relay port")
	debug := fs.Bool("debug", false, "trace")
	// "render" is the subcommand, not a flag: parsing the whole argument list
	// would stop at it and silently ignore every flag after it.
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	setupLogging(resolveDebug(*debug))

	assignments := map[string]string{}
	if data, err := os.ReadFile(*statusPath); err == nil {
		var status struct {
			Assignments map[string]string `json:"assignments"`
		}
		if err := json.Unmarshal(data, &status); err != nil {
			return fmt.Errorf("status: %w", err)
		}
		if status.Assignments != nil {
			assignments = status.Assignments
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	addrs := map[string]string{}
	if data, err := os.ReadFile(*registryPath); err == nil {
		var reg struct {
			Exits []struct {
				ID      string `json:"id"`
				Address string `json:"address"`
			} `json:"exits"`
		}
		if err := json.Unmarshal(data, &reg); err != nil {
			return fmt.Errorf("registry: %w", err)
		}
		for _, e := range reg.Exits {
			if e.ID != "" && e.Address != "" {
				addrs[e.ID] = e.Address
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	rendered := exitroute.RenderRelayNAT(assignments, addrs, exitroute.RelayNATOptions{
		Dev: *dev, Subnet: *subnet, FakeIP: *fakeIP, RelayPort: *port,
	})
	if *out == "" {
		fmt.Print(rendered)
		return nil
	}
	if previous, err := os.ReadFile(*out); err == nil && string(previous) == rendered {
		fmt.Println("unchanged")
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0755); err != nil {
		return err
	}
	tmp := *out + ".tmp"
	if err := os.WriteFile(tmp, []byte(rendered), 0644); err != nil {
		return err
	}
	if err := os.Rename(tmp, *out); err != nil {
		return err
	}
	fmt.Println("changed")
	return nil
}
