//go:build linux && !android

package workbenchterm

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIsolatedLinuxPTY(t *testing.T) {
	if os.Getenv("CWC_WORKBENCH_LINUX_TEST") != "1" {
		t.Skip("requires explicit opt-in, unprivileged user namespaces and a user systemd manager")
	}
	runner, err := NewLinuxRunner()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	s, err := Open(ctx, invited(), runner)
	if err != nil {
		t.Fatal(err)
	}
	k := Key{s.grant.Scope, s.ID()}
	p := s.pty.(*linuxPTY)
	if !p.boundedScope() {
		t.Fatal("no verified cgroup")
	}
	until := func(want string) string {
		t.Helper()
		var out bytes.Buffer
		for out.Len() < 8192 {
			b := make([]byte, 1024)
			n, err := s.Read(k, b)
			out.Write(b[:n])
			if strings.Contains(out.String(), want) {
				return out.String()
			}
			if err != nil {
				t.Fatalf("expected %q (%v): %q", want, err, out.String())
			}
		}
		t.Fatal("terminal output exceeded test limit")
		return ""
	}
	until(initialPrompt)
	send := func(v string) {
		t.Helper()
		if _, err := s.Write(k, []byte(v+"\r")); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Resize(k, 103, 37); err != nil {
		t.Fatal(err)
	}
	send("stty size")
	until("37 103")
	send("printf '%s%s\\n' hello world")
	until("helloworld")
	send("[ ! -e /home ] && [ ! -e /run ] && [ ! -e /etc ] && [ ! -e /proc ] && [ ! -e /usr/bin ] && [ ! -e /usr/share ] && [ -z \"$DISPLAY$WAYLAND_DISPLAY$SSH_AUTH_SOCK\" ] && echo ONLY'-'SCRATCH")
	until("ONLY-SCRATCH")
	send("sleep 40 &")
	until("sleep 40")
	// Inspect only this generated cgroup, not any other host processes.
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", p.cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	group := filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(strings.TrimSpace(string(data)), "0::"))
	if filepath.Base(group) != p.unit {
		t.Fatal("wrong cgroup")
	}
	deadline := time.Now().Add(time.Second)
	sawChild := false
	for time.Now().Before(deadline) {
		raw, _ := os.ReadFile(filepath.Join(group, "cgroup.procs"))
		for _, pid := range strings.Fields(string(raw)) {
			name, _ := os.ReadFile("/proc/" + pid + "/comm")
			if strings.TrimSpace(string(name)) == "sleep" {
				sawChild = true
			}
		}
		if sawChild {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !sawChild {
		t.Fatal("test child did not run inside the session scope")
	}
	cancel()
	select {
	case <-s.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("cancel failed to reap terminal")
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(filepath.Join(group, "cgroup.procs"))
		if os.IsNotExist(err) || (err == nil && len(bytes.TrimSpace(raw)) == 0) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("process tree survived terminal cancellation")
}

var _ io.ReadWriteCloser = (*linuxPTY)(nil)
