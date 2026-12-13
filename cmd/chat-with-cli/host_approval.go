package main

import (
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/ifloppy/chat-with-cli/internal/config"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/oauthclient"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

// One private sidecar per feature keeps the managed config and the other
// feature untouched. Neither the Relay nor a challenge selects this file.
func approvalPath(path, feature string) string { return path + "." + feature + "-approval.toml" }

func approvalBinding(path, feature, origin, owner, id string) string {
	// This digest is a scope label, not a credential. Trust comes from the
	// local private file plus the normal authenticated Agent and browser.
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join([]string{"cwc-host-approval-v1", path, feature, strings.TrimSuffix(origin, "/"), owner, id}, "\x00"))))
}

func localApproval(path, feature, origin, owner, id string) func() string {
	if path == "" || origin == "" || owner == "" || id == "" || !workbenchPlatform() {
		return nil
	}
	path, err := normalizeUserPath(path)
	if err != nil {
		return nil
	}
	binding := approvalBinding(path, feature, origin, owner, id)
	file := approvalPath(path, feature)
	return func() string {
		// Do not cache a grant across a local change, even auto -> ask -> auto.
		// Tiny, bounded and checked before PTY actions and desktop frames.
		if !privateApprovalFile(file) {
			return ""
		}
		v, err := config.Load(file)
		if err != nil || len(v) != 3 || v.String("", "agent.host_approval") != feature || v.String("", "agent.binding") != binding {
			return ""
		}
		generation, valid := protocol.NormalizeDeviceID(v.String("", "agent.generation"))
		if !valid {
			return ""
		}
		return generation
	}
}

func configuredApproval(v config.Values, feature string) (origin, owner, id string, ok bool) {
	key := "agent.host_" + feature
	origin = strings.TrimSuffix(v.String("", "agent.relay_url"), "/")
	owner = v.String("", key+"_owner")
	id, valid := protocol.NormalizeDeviceID(v.String("", "agent.device_id"))
	u, err := url.Parse(origin)
	profile, known := canonicalCapabilityProfile(v.String("", "agent.profile"))
	if !valid || !known || !v.Bool(false, key) || owner == "" || owner != strings.TrimSpace(owner) || strings.ContainsAny(owner, "\x00\r\n") ||
		err != nil || u.Hostname() == "" || u.Scheme != "https" || origin != "https://"+u.Host ||
		!v.Bool(true, "agent.allow_screen") || !v.Bool(true, "agent.allow_computer_use") {
		return
	}
	switch feature {
	case "terminal":
		ok = profile == "all" && v.String("none", "agent.exec_sandbox") == "none" && v.Bool(true, "agent.allow_exec") && v.Bool(true, "agent.allow_file_write") &&
			v.Bool(true, "agent.allow_accessibility") && len(v.Strings("agent.protected_paths")) == 0 && len(v.Strings("agent.redact_line_terms")) == 0
	case "desktop":
		ok = (profile == "all" || profile == "desktop-computer-use") && v.String("", key+"_origin") == origin
	}
	return
}

func runAgentApproval(args []string) error {
	fs := flag.NewFlagSet("agent approval", flag.ContinueOnError)
	cfg := fs.String("config", oauthclient.DefaultConfigPath(), "existing managed Agent config")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: cwc agent approval [--config FILE] [terminal|desktop] [auto|ask]\nDefault ask. Auto still requires a visible stop window and the system desktop picker.")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if !workbenchPlatform() {
		return errors.New("owner approval settings require a supported Linux workstation")
	}
	feature, mode := fs.Arg(0), fs.Arg(1)
	if fs.NArg() > 2 || fs.NArg() > 0 && feature != "terminal" && feature != "desktop" || fs.NArg() == 2 && mode != "ask" && mode != "auto" {
		fs.Usage()
		return errors.New("invalid host approval setting")
	}
	path, err := normalizeUserPath(*cfg)
	if err != nil {
		return err
	}
	if mode == "ask" {
		// Revocation must also work if the primary config was moved or damaged.
		if err := saveApproval(path, feature, ""); err != nil {
			return err
		}
		fmt.Printf("%s: ask. Automatic sessions will close. New requests require local approval.\n", feature)
		return nil
	}
	v, err := config.Load(path)
	if err != nil {
		return err
	}
	for _, name := range []string{"terminal", "desktop"} {
		if feature != "" && name != feature {
			continue
		}
		origin, owner, id, ok := configuredApproval(v, name)
		if mode == "auto" {
			if !ok || !privateApprovalFile(path) {
				return errors.New("enable and pin this feature on a supported Agent and restrict the config file to its owner")
			}
			identity, err := normalizeUserPath(v.String("", "agent.identity"))
			if err != nil {
				return errors.New("missing enrolled identity")
			}
			key, err := deviceidentity.Load(identity)
			if err != nil || key.ID() != id {
				return errors.New("device identity does not match the enrollment")
			}
			if localApproval(path, name, origin, owner, id)() == "" {
				if err := saveApproval(path, name, approvalBinding(path, name, origin, owner, id)); err != nil {
					return err
				}
			}
		}
		label := "ask"
		if !ok {
			label = "not configured"
		} else if localApproval(path, name, origin, owner, id)() != "" {
			label = "auto"
		}
		if mode == "auto" && label != "auto" {
			return errors.New("could not verify the saved approval")
		}
		fmt.Printf("%s: %s\n", name, label)
	}
	fmt.Println("Device setting for the current site, owner and enrollment. Auto skips the CWC click only. Keep the stop window visible; desktop still needs system screen selection.")
	fmt.Println("Change: cwc agent approval [--config FILE] terminal|desktop auto|ask. No restart for an already enabled feature.")
	return nil
}

func saveApproval(path, feature, binding string) error {
	file := approvalPath(path, feature)
	if _, err := os.Lstat(file); err == nil {
		v, err := config.Load(file)
		if err != nil || v.String("", "agent.host_approval") != feature {
			return errors.New("refusing to overwrite an unrelated approval file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	} else if binding == "" {
		return nil
	}
	v := map[string]any{"agent.host_approval": feature}
	if binding != "" {
		v["agent.binding"] = binding
		v["agent.generation"] = protocol.NewID()
	}
	return config.Write(file, v)
}
