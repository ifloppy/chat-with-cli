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
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ifloppy/chat-with-cli/internal/securefile"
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

// Read from protected Agent state, never from a command line or a process
// environment inherited by child processes. Re-read on each call for unpair.
const ClipboardPairFile = "android-clipboard.pair"

func ValidClipboardPair(value string) bool {
	_, _, ok := clipboardPair(value)
	return ok
}

func (e *Engine) loadClipboardPair() ([32]byte, [32]byte, bool) {
	var empty [32]byte
	if e.cfg.StateDir == "" {
		return empty, empty, false
	}
	f, err := securefile.Open(filepath.Join(e.cfg.StateDir, ClipboardPairFile), os.O_RDONLY, 0, "clipboard pairing")
	if err != nil {
		return empty, empty, false
	}
	defer f.Close()
	if securefile.CheckPrivateFile(f) != nil {
		return empty, empty, false
	}
	b, err := io.ReadAll(io.LimitReader(f, 131))
	if err != nil || len(b) > 130 {
		return empty, empty, false
	}
	defer clear(b)
	return clipboardPair(strings.TrimSuffix(string(b), "\n"))
}

func (e *Engine) AndroidClipboardAvailable() bool {
	return e.clipboardBackend(runtime.GOOS == "android") != ClipboardModeOff
}

func (e *Engine) AndroidClipboardSet(ctx context.Context, in AndroidClipboardInput) error {
	return e.writeAndroidClipboard(ctx, in.Text, runtime.GOOS == "android", setTermuxClipboard)
}

func (e *Engine) writeAndroidClipboard(ctx context.Context, text string, android bool, termuxWrite func(context.Context, string) error) error {
	if !android {
		return errors.New("clipboard writing requires the Android Termux Agent")
	}
	if !e.cfg.AllowComputerControl {
		return errors.New("Android computer control is disabled")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateClipboardText(text); err != nil {
		return err
	}
	switch e.clipboardBackend(android) {
	case ClipboardModeTermux:
		// Opt-in is read per request. Never fall back after disabled/missing
		// Termux:API, execution failure, cancellation, or unconfirmed write.
		return termuxWrite(ctx, text)
	case ClipboardModeAPK:
		fp, token, ok := e.loadClipboardPair()
		if !ok {
			return errors.New("pair the CWC Clipboard app with the Termux Agent first")
		}
		return setAndroidClipboard(ctx, androidClipboardAddress, fp, token, text)
	default:
		return errors.New("clipboard writing is disabled; opt in locally with cwc agent clipboard termux-enable or pair the CWC Clipboard app")
	}
}

func validateClipboardText(text string) error {
	if len(text) > androidClipboardLimit || !utf8.ValidString(text) || strings.TrimSpace(text) == "" || strings.ContainsRune(text, 0) {
		return errors.New("clipboard text must be non-blank UTF-8 without NUL and at most 64 KiB")
	}
	return nil
}

func setAndroidClipboard(ctx context.Context, address string, fingerprint, token [32]byte, text string) error {
	if err := validateClipboardText(text); err != nil {
		return err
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
