//go:build linux && !android

package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestTaskTerminalDrainsAfterFastExit(t *testing.T) {
	// Force the schedule where Wait wins the race against the first Read.
	cmd := exec.CommandContext(t.Context(), "sh", "-c", "printf 'last record'")
	term, err := startTaskTerminal(cmd)
	if err != nil {
		t.Fatal(err)
	}
	defer term.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	term.Finish()
	out, err := io.ReadAll(term)
	// Linux PTYs report EIO after the final slave closes.
	if err != nil && !errors.Is(err, syscall.EIO) {
		t.Fatal(err)
	}
	if string(out) != "last record" || time.Since(start) > time.Second {
		t.Fatalf("lost or delayed PTY tail: %q after %v", out, time.Since(start))
	}
}

func TestTaskTerminalBoundedWithInheritedSlave(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-c", "stty -echo; printf READY; read line; printf final")
	term, err := startTaskTerminal(cmd)
	if err != nil {
		t.Fatal(err)
	}
	defer term.Close()
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	ready := make([]byte, 5)
	if _, err := io.ReadFull(term, ready); err != nil || string(ready) != "READY" {
		t.Fatalf("fixture handshake: %q %v", ready, err)
	}

	// A separately reaped process keeps this test PTY's slave alive, so
	// drainage cannot rely on kernel EOF, a shell exit, or a terminal HUP.
	slave, err := os.OpenFile(fmt.Sprintf("/proc/%d/fd/1", cmd.Process.Pid), os.O_WRONLY|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	holder := exec.CommandContext(ctx, "sleep", "8")
	holder.Stdout = slave
	err = holder.Start()
	_ = slave.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = holder.Process.Kill()
		_ = holder.Wait()
	}()

	type result struct {
		out []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		out, err := io.ReadAll(term)
		done <- result{out, err}
	}()
	if _, err := term.Write([]byte("go\n")); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	term.Finish()
	select {
	case r := <-done:
		if string(r.out) != "final" || !errors.Is(r.err, os.ErrDeadlineExceeded) {
			t.Fatalf("unexpected drain result: %q %v", r.out, r.err)
		}
		if time.Since(start) > 3*time.Second {
			t.Fatal("inherited slave held the task open too long")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reader still blocked on inherited PTY slave")
	}
}

func TestTaskTerminalCloseInterruptsRead(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "sleep", "8")
	term, err := startTaskTerminal(cmd)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	defer term.Close()
	done := make(chan error, 1)
	go func() {
		var buf [1]byte
		_, err := term.Read(buf[:])
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("read returned before close: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if err := term.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrClosed) {
			t.Fatalf("blocked read after close: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("close did not interrupt a blocked reader")
	}
}
