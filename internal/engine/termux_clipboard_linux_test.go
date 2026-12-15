package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func termuxFixture(t *testing.T, body string) (string, string) {
	t.Helper()
	prefix := filepath.Join(t.TempDir(), "files", "usr")
	bin := filepath.Join(prefix, "bin")
	if err := os.MkdirAll(bin, 0755); err != nil {
		t.Fatal(err)
	}
	// Match Android ContextImpl's default app files directory permissions.
	if err := os.Chmod(filepath.Dir(prefix), 0771); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(bin, termuxClipboardCommand)
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"+body+"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	return prefix, script
}

func TestTermuxClipboardSubprocess(t *testing.T) {
	t.Setenv("BASH_ENV", "must-not-reach-child")
	t.Setenv("TERMUX_CLIPBOARD_UNTRUSTED", "must-not-reach-child")
	t.Setenv("PATH", t.TempDir()) // no lookup by PATH
	text := "--多行 🎉\n' \" $(no-shell) `no-shell`\t   \n"
	prefix, _ := termuxFixture(t, `[ "$#" = 0 ] || exit 4
[ -z "${BASH_ENV:-}${TERMUX_CLIPBOARD_UNTRUSTED:-}" ] || exit 5
/usr/bin/cat > received`)
	if err := invokeTermuxClipboard(context.Background(), prefix, text); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(prefix, "received"))
	if err != nil || string(b) != text {
		t.Fatal("Unicode, arguments, or trailing whitespace changed")
	}
	for _, tc := range []struct {
		name, body string
	}{
		{"nonzero", "exit 7"},
		{"stdout at exit zero", "/usr/bin/cat; exit 0"},
		{"stderr at exit zero", "/usr/bin/cat >&2; exit 0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prefix, _ := termuxFixture(t, tc.body)
			err := invokeTermuxClipboard(context.Background(), prefix, text)
			if err == nil || strings.Contains(err.Error(), "多行") || strings.Contains(err.Error(), prefix) {
				t.Fatal("error not rejected or not sanitized")
			}
		})
	}
}

func TestTermuxClipboardHelperTrustAndCancellation(t *testing.T) {
	t.Run("dependency", func(t *testing.T) {
		prefix, script := termuxFixture(t, "exit 0")
		if err := os.Chmod(script, 0777); err != nil {
			t.Fatal(err)
		}
		if err := invokeTermuxClipboard(context.Background(), prefix, "x"); !errors.Is(err, errTermuxClipboardDependency) {
			t.Fatal("writable helper accepted")
		}
		if err := os.Remove(script); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/bin/true", script); err != nil {
			t.Fatal(err)
		}
		if err := invokeTermuxClipboard(context.Background(), prefix, "x"); !errors.Is(err, errTermuxClipboardDependency) {
			t.Fatal("link helper accepted")
		}
		if err := os.Remove(script); err != nil {
			t.Fatal(err)
		}
		if err := invokeTermuxClipboard(context.Background(), prefix, "x"); !errors.Is(err, errTermuxClipboardDependency) {
			t.Fatal("absent helper reported success")
		}
	})
	t.Run("cancel subprocess group", func(t *testing.T) {
		prefix, _ := termuxFixture(t, `(/usr/bin/sleep 0.55; : > child-survived) &
: > started
wait`)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- invokeTermuxClipboard(ctx, prefix, "text") }()
		deadline := time.Now().Add(2 * time.Second)
		for {
			if _, err := os.Stat(filepath.Join(prefix, "started")); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("helper did not start")
			}
			time.Sleep(time.Millisecond)
		}
		cancel()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "canceled") {
				t.Fatal("canceled helper reported success")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("cancellation did not stop the command")
		}
		time.Sleep(600 * time.Millisecond)
		if _, err := os.Stat(filepath.Join(prefix, "child-survived")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("descendant not canceled")
		}
	})
}
