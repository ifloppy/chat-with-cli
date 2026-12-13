//go:build linux && !android

package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func privateEngine(t *testing.T, write bool) (*Engine, PrivatePTYSource) {
	t.Helper()
	root := t.TempDir()
	state := t.TempDir()
	e, err := New(Config{Roots: []string{root}, AllowExec: true, AllowFileWrite: write, ExecSandbox: "landlock", StateDir: state,
		KillSwitchPath: filepath.Join(state, "stop"), MaxActiveTasks: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	return e, PrivatePTYSource{Enabled: true, Root: root, OwnerActive: func() bool { return true }}
}

func TestPrivatePTYPolicy(t *testing.T) {
	e, source := privateEngine(t, false)
	symlink := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(source.Root, symlink); err != nil {
		t.Fatal(err)
	}
	for label, bad := range map[string]PrivatePTYSource{
		"missing":      {},
		"opt-in":       {Root: source.Root, OwnerActive: source.OwnerActive},
		"unauthorized": {Root: source.Root, Enabled: true},
		"revoked":      {Root: source.Root, Enabled: true, OwnerActive: func() bool { return false }},
		"write":        {Root: source.Root, Enabled: true, OwnerActive: source.OwnerActive, AllowWrite: true},
		"outside":      {Root: t.TempDir(), Enabled: true, OwnerActive: source.OwnerActive},
		"alias":        {Root: symlink, Enabled: true, OwnerActive: source.OwnerActive},
		"protected":    {Root: e.cfg.StateDir, Enabled: true, OwnerActive: source.OwnerActive},
	} {
		t.Run(label, func(t *testing.T) {
			if p, err := e.OpenPrivatePTY(t.Context(), bad); p != nil || !errors.Is(err, errPrivatePTY) {
				t.Fatal("invalid source accepted")
			}
		})
	}
	for _, cfg := range []Config{
		{AllowExec: true, ExecSandbox: "none"},
		{AllowExec: true, ExecSandbox: "protected"},
		{AllowExec: false, ExecSandbox: "landlock"},
		{AllowExec: true, ExecSandbox: "landlock", RedactLineTerms: []string{"private-term"}},
	} {
		cfg.Roots = []string{source.Root}
		cfg.StateDir = t.TempDir()
		other, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if p, err := other.OpenPrivatePTY(t.Context(), source); p != nil || !errors.Is(err, errPrivatePTY) {
			t.Fatal("invalid profile accepted")
		}
		_ = other.Close()
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if p, err := e.OpenPrivatePTY(cancelled, source); p != nil || err == nil {
		t.Fatal("cancelled owner accepted")
	}
	e.tasks.slots <- struct{}{}
	if p, err := e.OpenPrivatePTY(t.Context(), source); p != nil || err == nil {
		t.Fatal("task limit ignored")
	}
	<-e.tasks.slots
	_ = e.Close()
	if p, err := e.OpenPrivatePTY(t.Context(), source); p != nil || err == nil {
		t.Fatal("terminal after engine close")
	}
}

func TestPrivatePTYProjectPin(t *testing.T) {
	e, source := privateEngine(t, false)
	path := filepath.Join(source.Root, "project")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	pinned, err := e.privateProject(path)
	if err != nil {
		t.Fatal(err)
	}
	defer pinned.Close()
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	after, err := pinned.Stat()
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("project handle no longer refers to the approved directory", err)
	}
}

func checkPrivateReaped(t *testing.T, e *Engine, p PrivatePTY) {
	t.Helper()
	select {
	case <-p.Done():
	case <-time.After(4 * time.Second):
		t.Fatal("terminal not reaped")
	}
	if len(e.tasks.slots) != 0 {
		t.Fatal("task slot retained")
	}
	entries, err := os.ReadDir(e.tasks.dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("unexpected persistent task journal or metadata", err)
	}
	if _, err := p.Write([]byte("x")); err == nil {
		t.Fatal("input accepted after revocation")
	}
	if _, err := p.Read(make([]byte, 16)); err == nil {
		t.Fatal("output accepted after revocation")
	}
	if err := p.Resize(40, 20); err == nil {
		t.Fatal("resize accepted after revocation")
	}
	scope := p.(*devicePTY).scope
	deadline := time.Now().Add(3 * time.Second)
	for {
		events, err := os.ReadFile(filepath.Join(scope, "cgroup.events"))
		if os.IsNotExist(err) || err == nil && strings.Contains(string(events), "populated 0") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("scope retained a process after close", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestPrivatePTYLinux(t *testing.T) {
	if os.Getenv("CWC_PRIVATE_PTY_TEST") != "1" {
		t.Skip("requires explicit opt-in, systemd user scopes, bubblewrap, Landlock and Bash")
	}
	cli := filepath.Join(t.TempDir(), "cwc")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", cli, "../../cmd/chat-with-cli")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fixture CLI: %v %s", err, out)
	}
	t.Setenv("CWC_PRIVATE_SENTINEL", "synthetic")
	t.Run("failed startup", func(t *testing.T) {
		e, s := privateEngine(t, false)
		if p, err := e.openPrivatePTY(t.Context(), s, "/usr/bin/true"); p != nil || err == nil || len(e.tasks.slots) != 0 {
			t.Fatal("failed startup not reaped")
		}
	})
	for _, mode := range []string{"owner loss", "cancel", "expiry", "emergency", "disconnect", "engine close", "explicit close", "normal exit", "profile write only", "authorized write"} {
		t.Run(mode, func(t *testing.T) {
			write := mode == "authorized write"
			e, s := privateEngine(t, write || mode == "profile write only")
			s.AllowWrite = write
			var revoked atomic.Bool
			s.OwnerActive = func() bool { return !revoked.Load() }
			marker := filepath.Join(s.Root, "fixture.txt")
			if err := os.WriteFile(marker, []byte("owner-fixture\n"), 0600); err != nil {
				t.Fatal(err)
			}
			lifetime := 10 * time.Second
			if mode == "expiry" {
				lifetime = 2 * time.Second
			}
			ctx, cancel := context.WithTimeout(t.Context(), lifetime)
			defer cancel()
			p, err := e.openPrivatePTY(ctx, s, cli)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			if extra, err := e.openPrivatePTY(ctx, s, cli); extra != nil || err == nil {
				t.Fatal("duplicate device session")
			}
			if err := p.Resize(93, 31); err != nil {
				t.Fatal(err)
			}
			if err := p.Resize(0, 0); err == nil {
				t.Fatal("invalid terminal dimensions accepted")
			}
			if _, err := p.Write(make([]byte, 8193)); err == nil {
				t.Fatal("oversized frame accepted")
			}
			send := func(line string) {
				t.Helper()
				if _, err := fmt.Fprint(p, line+"\r"); err != nil {
					t.Fatal(err)
				}
			}
			var output strings.Builder
			readUntil := func(token string) {
				t.Helper()
				for output.Len() < 8192 && !strings.Contains(output.String(), token) {
					var b [2048]byte
					n, err := p.Read(b[:])
					output.Write(b[:n])
					if err != nil && !strings.Contains(output.String(), token) {
						t.Fatalf("fixture read: %s (%q)", err, output.String())
					}
				}
				if !strings.Contains(output.String(), token) {
					t.Fatal("fixture marker not received")
				}
			}
			readUntil(privatePrompt)
			send("printf 'cwd=%s\\n' \"$PWD\"; cat fixture.txt; stty size")
			send("[ -t 0 ] && [ -t 1 ] && ! shopt -q login_shell && [ -z \"$CWC_PRIVATE_SENTINEL\" ] && [ \"$HISTFILE\" = /dev/null ] && [ \"$HOME\" = /tmp/.cwc-pty-home ] && printf 'terminal-%s\\n' ready")
			readUntil("terminal-ready")
			for _, token := range []string{"cwd=" + s.Root, "owner-fixture", "31 93"} {
				if !strings.Contains(output.String(), token) {
					t.Fatalf("missing %q (%q)", token, output.String())
				}
			}
			if write {
				send("printf '%s\\n' updated > fixture.txt && printf 'write-%s\\n' done")
				readUntil("write-done")
				if data, err := os.ReadFile(marker); err != nil || string(data) != "updated\n" {
					t.Fatal("project file not updated")
				}
			} else {
				send("[ ! -w fixture.txt ] && printf 'read-%s\\n' only")
				readUntil("read-only")
			}
			if mode == "normal exit" {
				send("printf 'last-%s\\n' record; exit")
				readUntil("last-record")
			} else {
				send("sleep 40 & printf 'child-%s\\n' ready")
				readUntil("child-ready")
				reader := make(chan struct{})
				go func() { _, _ = io.Copy(io.Discard, p); close(reader) }()
				switch mode {
				case "owner loss":
					revoked.Store(true)
				case "expiry":
					// No command or browser heartbeat is needed for expiry.
				case "emergency":
					if err := os.WriteFile(e.cfg.KillSwitchPath, nil, 0600); err != nil {
						t.Fatal(err)
					}
				case "disconnect":
					e.EndRemoteSession()
				case "engine close":
					_ = e.Close()
				case "explicit close":
					_ = p.Close()
				default:
					cancel()
				}
				select {
				case <-reader:
				case <-time.After(3 * time.Second):
					t.Fatal("blocked read survived loss")
				}
			}
			checkPrivateReaped(t, e, p)
		})
	}
}
