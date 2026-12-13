//go:build linux && !android

package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"golang.org/x/sys/unix"
)

func privateTTY() (*os.File, bool) {
	fd, err := unix.Open("/dev/tty", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, false
	}
	group, err := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
	mode, modeErr := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil || group != unix.Getpgrp() || modeErr != nil || mode.Lflag&unix.ICANON == 0 {
		_ = unix.Close(fd)
		return nil, false
	}
	return os.NewFile(uintptr(fd), "private terminal confirmation"), true
}

func privateTTYAvailable() bool {
	tty, ok := privateTTY()
	if ok {
		_ = tty.Close()
	}
	return ok
}

func confirmPrivateTTY(ctx context.Context, ch deviceidentity.OwnerChallenge, root string) bool {
	tty, ok := privateTTY()
	if !ok {
		return false
	}
	defer tty.Close()
	return readPrivateConsent(ctx, tty, ch, root)
}

// No fallback to stdin, background prompts, browser-supplied approvals or
// "remember this choice". Never print raw control characters from the peer.
func readPrivateConsent(ctx context.Context, tty *os.File, ch deviceidentity.OwnerChallenge, root string) bool {
	if ctx.Err() != nil || ch.Purpose != deviceidentity.OwnerShell || !ch.AllowInput ||
		ch.ConfirmBy <= time.Now().Unix() || ch.ConfirmBy > time.Now().Unix()+75 {
		return false
	}
	access := "READ ONLY"
	if ch.ProjectWrite {
		access = "READ/WRITE (including deletion)"
	}
	code := strings.ToLower(rand.Text()[:6])
	_, err := fmt.Fprintf(tty, "\nCWC PRIVATE TERMINAL: approve only your own browser.\nRelay %q · owner %q\nDevice %q · connection %q\nBrowser %q · request %q\nInteractive Bash in %q · %s · expires %s\nRelay sees input and output. Ctrl+C here stops the Agent and session.\nType %s then Enter to approve once; anything else denies: ",
		ch.Origin, ch.OwnerID, ch.Route, ch.ConnectionID, ch.BrowserID, ch.GrantID, root, access, time.Unix(ch.ExpiresAt, 0).Format(time.RFC3339), code)
	if err != nil {
		return false
	}
	fd := int(tty.Fd())
	if unix.SetNonblock(fd, true) != nil {
		return false
	}
	for ctx.Err() == nil && time.Now().Unix() < ch.ConfirmBy {
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(poll, 150)
		if err == unix.EINTR || err == nil && n == 0 {
			continue
		}
		if err != nil || poll[0].Revents != unix.POLLIN {
			return false
		}
		var input [128]byte
		n, err = unix.Read(fd, input[:])
		return err == nil && n > 0 && n < len(input) && input[n-1] == '\n' && strings.TrimSpace(string(input[:n])) == code && ctx.Err() == nil && time.Now().Unix() < ch.ConfirmBy
	}
	return false
}
