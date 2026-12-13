//go:build linux && !android

package main

import (
	"context"
	"io"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
)

// Only a synthetic terminal. Never open the operator's physical /dev/tty.
func TestPrivateTerminalTTYConsent(t *testing.T) {
	for _, mode := range []string{"correct", "decline", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			master, slave, err := pty.Open()
			if err != nil {
				t.Fatal(err)
			}
			defer master.Close()
			defer slave.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)

			ch := deviceidentity.OwnerChallenge{Origin: "https://private.test", OwnerID: "owner", Route: "id/fixture", Purpose: deviceidentity.OwnerShell, ConnectionID: "connection", BrowserID: "browser", GrantID: "grant", ConfirmBy: time.Now().Unix() + 10, ExpiresAt: time.Now().Unix() + 30, AllowInput: true, ProjectWrite: true}
			answer := make(chan bool, 1)
			go func() { defer close(answer); answer <- readPrivateConsent(ctx, slave, ch, "/tmp/sample") }()
			defer func() { cancel(); <-answer }()
			challenge := regexp.MustCompile("Type ([a-z0-9]{6}) then Enter")
			prompt := make(chan string, 1)
			go func() {
				var body strings.Builder
				var buffer [1024]byte
				for body.Len() < 4096 {
					n, err := master.Read(buffer[:])
					body.Write(buffer[:n])
					if err != nil || strings.Contains(body.String(), "anything else denies:") {
						break
					}
				}
				prompt <- body.String()
			}()
			var text string
			select {
			case text = <-prompt:
			case <-ctx.Done():
				t.Fatal("missing local prompt")
			}
			code := challenge.FindStringSubmatch(text)
			if len(code) != 2 || !strings.Contains(text, "/tmp/sample") || !strings.Contains(text, "READ/WRITE") || !strings.Contains(text, ch.Origin) {
				t.Fatal("request scope or one-time confirmation missing")
			}
			switch mode {
			case "correct":
				_, err = io.WriteString(master, code[1]+"\n")
			case "decline":
				_, err = io.WriteString(master, "no\n")
			case "cancel":
				cancel()
			}
			if err != nil {
				t.Fatal(err)
			}
			select {
			case granted := <-answer:
				if granted != (mode == "correct") {
					t.Fatal("incorrect local decision")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("prompt outlived decision")
			}
		})
	}
}
