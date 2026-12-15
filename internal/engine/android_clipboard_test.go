package engine

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// This loopback peer speaks the same binary TLS protocol as the APK. It
// does not emulate ClipboardManager or prove a device allows a paste.
func TestClipboardPinnedTLS(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	cert := fixture.TLS.Certificates[0]
	fixture.Close()
	fp := sha256.Sum256(cert.Certificate[0])
	token := sha256.Sum256([]byte("disposable test pair"))
	value := hex.EncodeToString(fp[:]) + "." + hex.EncodeToString(token[:])
	if !ValidClipboardPair(value) || ValidClipboardPair(value+"a") || ValidClipboardPair("x"+value[1:]) {
		t.Fatal("pair validation")
	}
	state := t.TempDir()
	e := Engine{cfg: Config{StateDir: state}}
	path := filepath.Join(state, ClipboardPairFile)
	if err := os.WriteFile(path, []byte(value+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if a, b, ok := e.loadClipboardPair(); !ok || a != fp || b != token {
		t.Fatal("pair unavailable")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := e.loadClipboardPair(); ok {
		t.Fatal("local revocation ignored")
	}
	for _, tc := range []struct {
		name, input string
		badPin      bool
		ack         byte
	}{
		{"unicode", "  中文💡\n𝄞\t  ", false, 1},
		{"limit", strings.Repeat("x", androidClipboardLimit), false, 1},
		{"pin mismatch", "do-not-send", true, 1},
		{"rejected", "policy-blocked", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			got := make(chan []byte, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					got <- nil
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(2 * time.Second))
				header := make([]byte, 40)
				n, err := io.ReadFull(c, header)
				if err != nil {
					got <- header[:n]
					return
				}
				if string(header[:4]) != "CWC1" || string(header[4:36]) != string(token[:]) || binary.BigEndian.Uint32(header[36:]) != uint32(len(tc.input)) {
					got <- nil
					return
				}
				buf := make([]byte, len(tc.input))
				if _, err = io.ReadFull(c, buf); err != nil {
					got <- nil
					return
				}
				got <- buf
				_, _ = c.Write([]byte{tc.ack})
			}()
			pin := fp
			if tc.badPin {
				pin[0] ^= 1
			}
			err = setAndroidClipboard(ctx, ln.Addr().String(), pin, token, tc.input)
			if (err == nil) != (tc.ack == 1 && !tc.badPin) {
				t.Fatalf("status: %v", err)
			}
			if err != nil && strings.Contains(err.Error(), tc.input) {
				t.Fatal("payload exposed")
			}
			select {
			case msg := <-got:
				if tc.badPin && len(msg) != 0 {
					t.Fatal("data sent before authenticating peer")
				}
				if !tc.badPin && string(msg) != tc.input {
					t.Fatal("text did not roundtrip")
				}
			case <-ctx.Done():
				t.Fatal("peer timed out")
			}
		})
	}
	for _, invalid := range []string{"", "\x00", "\xff", strings.Repeat("x", androidClipboardLimit+1)} {
		err := setAndroidClipboard(context.Background(), "invalid", fp, token, invalid)
		if err == nil || !strings.Contains(err.Error(), "UTF-8") {
			t.Fatal("invalid text not rejected before dial")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := setAndroidClipboard(ctx, net.JoinHostPort("127.0.0.1", "1"), fp, token, "test"); err == nil {
		t.Fatal("canceled transfer")
	}
}
