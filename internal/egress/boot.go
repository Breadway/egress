package egress

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"egress/internal/netid"
	"egress/internal/split"
)

// bootMarkerPath records "do not start at boot" across installs and updates.
// An update reinstalls the service, so the preference has to live outside it.
func bootMarkerPath() string { return filepath.Join(split.ProfileDir(), "no-boot") }

// bootDisabled reports the saved preference.
func bootDisabled() bool {
	_, err := os.Stat(bootMarkerPath())
	return err == nil
}

func setBootPreference(off bool) error {
	path := bootMarkerPath()
	if off {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		return os.WriteFile(path, []byte("1\n"), 0600)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// cmdBoot turns the boot start on or off without touching the current session.
// The update check keeps running either way, so a machine that stays off the
// tunnel still receives fixes.
func cmdBoot(args []string) error {
	if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
		return errors.New("usage: egress boot on|off")
	}
	off := args[0] == "off"
	plat := newPlatform()
	if err := plat.RequirePrivilege(); err != nil {
		return err
	}
	if err := setBootPreference(off); err != nil {
		return err
	}
	if err := setBootStart(!off); err != nil {
		return err
	}
	if off {
		fmt.Println("egress will not start at boot; the current session is unchanged")
	} else {
		fmt.Println("egress will start at boot again")
	}
	return nil
}

// cmdNetworks manages the SSID allowlist used by the per-user proxy.
func cmdNetworks(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: egress networks list|profiles|add <ssid>|remove <ssid>|clear")
	}
	dir := split.ProfileDir()
	if runtime.GOOS != "windows" {
		fmt.Fprintln(os.Stderr, "note: the SSID allowlist is enforced by the Windows per-user proxy; on this platform it is recorded but not applied")
	}
	switch args[0] {
	case "list":
		ssids := split.LoadNetworks(dir)
		if len(ssids) == 0 {
			fmt.Println("any network (no allowlist)")
			return nil
		}
		for _, ssid := range ssids {
			fmt.Println(ssid)
		}
		return nil
	case "add":
		if len(args) < 2 {
			return errors.New("usage: egress networks add <ssid>...")
		}
		ssids := split.LoadNetworks(dir)
		for _, add := range args[1:] {
			found := false
			for _, have := range ssids {
				if have == add {
					found = true
				}
			}
			if !found {
				ssids = append(ssids, add)
			}
		}
		if err := split.SaveNetworks(dir, ssids); err != nil {
			return err
		}
		fmt.Printf("networks: %v\n", ssids)
		return nil
	case "remove":
		if len(args) < 2 {
			return errors.New("usage: egress networks remove <ssid>")
		}
		var keep []string
		for _, have := range split.LoadNetworks(dir) {
			drop := false
			for _, name := range args[1:] {
				if have == name {
					drop = true
				}
			}
			if !drop {
				keep = append(keep, have)
			}
		}
		if err := split.SaveNetworks(dir, keep); err != nil {
			return err
		}
		fmt.Printf("networks: %v\n", keep)
		return nil
	case "clear":
		if err := split.SaveNetworks(dir, nil); err != nil {
			return err
		}
		fmt.Println("any network")
		return nil
	case "profiles":
		return listNetworkProfiles(dir)
	}
	return fmt.Errorf("unknown networks action %q", args[0])
}

// labelForProfile matches a profile file to its store record. The filename is
// the sanitized id (a legacy key stores "unknown|1.2.3.4" as
// "unknown_1.2.3.4"), so each record id and alias is mapped through the same
// ProfilePathIn before comparing.
func labelForProfile(store *netid.Store, dir, path string) string {
	for _, rec := range store.Records() {
		keys := append([]string{rec.ID}, rec.Aliases...)
		for _, key := range keys {
			if split.ProfilePathIn(dir, key) == path {
				return rec.Name
			}
		}
	}
	return ""
}

// listNetworkProfiles shows every split profile on this device with the label
// recorded the last time the network was active. The network id is a hash of
// every signal, so the stored label is the only human-readable name; nothing
// can be recovered from the id itself.
func listNetworkProfiles(dir string) error {
	store, err := netid.Open(dir)
	if err != nil {
		return err
	}
	files, err := filepath.Glob(filepath.Join(dir, "split-*.json"))
	if err != nil {
		return err
	}
	sort.Strings(files)
	shown := 0
	for _, path := range files {
		base := strings.TrimSuffix(filepath.Base(path), ".json")
		id := strings.TrimPrefix(base, "split-")
		if id == base || strings.Contains(base, ".bak-") {
			continue
		}
		label := labelForProfile(store, dir, path)
		if label == "" {
			label = "(unnamed: not seen on this device)"
		}
		updated := ""
		if info, serr := os.Stat(path); serr == nil {
			updated = info.ModTime().Format("2006-01-02 15:04")
		}
		entries := 0
		if p, perr := split.LoadProfile(path, id); perr == nil {
			entries = len(p.Entries)
		}
		fmt.Printf("%-34s %-32s %4d entries  %s\n", id, label, entries, updated)
		shown++
	}
	if shown == 0 {
		fmt.Println("no network profiles yet")
	}
	return nil
}
