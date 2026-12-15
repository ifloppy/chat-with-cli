package engine

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"
)

const androidClipboardLimit = 64 << 10
const androidClipboardAddress = "127.0.0.1:38143"

type AndroidClipboardInput struct {
	Text string `json:"text" jsonschema:"non-empty Unicode text, maximum 64 KiB in UTF-8"`
}

func clipboardPair(value string) ([32]byte, [32]byte, bool) {
	var fingerprint, secret [32]byte
	pin, token, ok := strings.Cut(value, ".")
	if !ok || len(pin) != 64 || len(token) != 64 {
		return fingerprint, secret, false
	}
	_, err1 := hex.Decode(fingerprint[:], []byte(pin))
	_, err2 := hex.Decode(secret[:], []byte(token))
	return fingerprint, secret, err1 == nil && err2 == nil
}

func (e *Engine) AndroidClipboardAvailable() bool {
	_, _, paired := clipboardPair(os.Getenv("CWC_ANDROID_CLIPBOARD_PAIR"))
	return runtime.GOOS == "android" && e.cfg.AllowComputerControl && paired
}

func (e *Engine) AndroidClipboardSet(ctx context.Context, in AndroidClipboardInput) error {
	if runtime.GOOS != "android" {
		return errors.New("clipboard writing requires the Android Termux Agent")
	}
	if !e.cfg.AllowComputerControl {
		return errors.New("Android computer control is disabled")
	}
	fp, token, ok := clipboardPair(os.Getenv("CWC_ANDROID_CLIPBOARD_PAIR"))
	if !ok {
		return errors.New("pair the CWC Clipboard app with the Termux Agent first")
	}
	return setAndroidClipboard(ctx, androidClipboardAddress, fp, token, in.Text)
}

func setAndroidClipboard(ctx context.Context, address string, fingerprint, token [32]byte, text string) error {
	if len(text) == 0 || len(text) > androidClipboardLimit || !utf8.ValidString(text) || strings.ContainsRune(text, 0) {
		return errors.New("clipboard text must be non-empty UTF-8 without NUL and at most 64 KiB")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// The publicly untrusted local app certificate is pinned at explicit
		// pairing. Refuse all other certificates before sending any bytes.
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) != 1 {
				return errors.New("unpaired clipboard app")
			}
			sum := sha256.Sum256(state.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(sum[:], fingerprint[:]) != 1 {
				return errors.New("unpaired clipboard app")
			}
			return nil
		},
	}
	conn, err := (&tls.Dialer{NetDialer: &net.Dialer{}, Config: cfg}).DialContext(ctx, "tcp4", address)
	if err != nil {
		return errors.New("open the paired CWC Clipboard app and tap Receive once")
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return errors.New("cannot establish clipboard transfer deadline")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var header [4 + 32 + 4]byte
	copy(header[:4], "CWC1")
	copy(header[4:36], token[:])
	binary.BigEndian.PutUint32(header[36:], uint32(len(text)))
	if _, err := conn.Write(header[:]); err != nil {
		return errors.New("clipboard transfer interrupted before confirmation")
	}
	if _, err := io.WriteString(conn, text); err != nil {
		return errors.New("clipboard transfer interrupted; check the phone before retrying")
	}
	var status [1]byte
	if _, err := io.ReadFull(conn, status[:]); err != nil {
		return errors.New("clipboard app did not confirm the write request; check the phone before retrying")
	}
	if status[0] != 1 {
		return errors.New("clipboard app did not accept the request; check local authorization and pair again if needed")
	}
	return nil
}
