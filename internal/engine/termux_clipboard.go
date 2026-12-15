package engine

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/securefile"
)

const (
	ClipboardModeFile   = "android-clipboard.mode"
	ClipboardModeTermux = "termux"
	ClipboardModeAPK    = "apk"
	ClipboardModeOff    = "off"

	// Do not accept a path from the request, environment, cwd or PATH. This
	// is the prefix of the official com.termux app and Android package.
	termuxClipboardPrefix  = "/data/data/com.termux/files/usr"
	termuxClipboardCommand = "termux-clipboard-set"
)

func (e *Engine) clipboardBackend(android bool) string {
	if !android || !e.cfg.AllowComputerControl || e.cfg.StateDir == "" {
		return ClipboardModeOff
	}
	f, err := securefile.Open(filepath.Join(e.cfg.StateDir, ClipboardModeFile), os.O_RDONLY, 0, "clipboard mode")
	if err == nil {
		defer f.Close()
		if securefile.CheckPrivateFile(f) != nil {
			return ClipboardModeOff
		}
		value, err := io.ReadAll(io.LimitReader(f, 16))
		if err != nil {
			return ClipboardModeOff
		}
		switch string(value) {
		case ClipboardModeTermux + "\n":
			return ClipboardModeTermux
		case ClipboardModeAPK + "\n":
			// Check the pairing below.
		default:
			return ClipboardModeOff
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return ClipboardModeOff
	}
	// Absent mode is the legacy alpha.25 opt-in via an existing pairing.
	if _, _, paired := e.loadClipboardPair(); paired {
		return ClipboardModeAPK
	}
	return ClipboardModeOff
}

var errTermuxClipboardDependency = errors.New("Termux clipboard command is unavailable: install the termux-api package and the matching Termux:API add-on, using the official Termux app")

func CheckTermuxClipboardHelper() error {
	// Never invoke the helper from a root or switched-identity Agent. This
	// feature uses the existing Android app permission, not an elevated UID.
	if os.Geteuid() < 10000 || os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() {
		return errTermuxClipboardDependency
	}
	_, err := termuxClipboardHelper(termuxClipboardPrefix)
	return err
}

func termuxClipboardHelper(prefix string) (string, error) {
	bin := filepath.Join(prefix, "bin")
	path := filepath.Join(bin, termuxClipboardCommand)
	// Android creates the app's files directory as 0771. The write bit
	// may belong to its own private application group, not other apps.
	appFiles, err := os.Lstat(filepath.Dir(prefix))
	if err != nil || !appFiles.IsDir() || appFiles.Mode().Perm()&0002 != 0 ||
		!clipboardFileOwned(appFiles) || (appFiles.Mode().Perm()&0020 != 0 && !clipboardFileOwnGroup(appFiles)) {
		return "", errTermuxClipboardDependency
	}
	for _, dir := range []string{prefix, bin} {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 || !clipboardFileOwned(info) {
			return "", errTermuxClipboardDependency
		}
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 ||
		info.Mode().Perm()&0100 == 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 || !clipboardFileOwned(info) {
		return "", errTermuxClipboardDependency
	}
	return path, nil
}

func setTermuxClipboard(ctx context.Context, text string) error {
	if err := CheckTermuxClipboardHelper(); err != nil {
		return err
	}
	return invokeTermuxClipboard(ctx, termuxClipboardPrefix, text)
}

// Neither stream is sent to the Agent log, response, or error. The official
// write handler has no output. Some helper-side errors are output even with
// a zero exit status, so do not treat an output-bearing exit as success.
type clipboardOutput struct{ seen atomic.Bool }

func (w *clipboardOutput) Write(p []byte) (int, error) {
	if len(p) > 0 {
		w.seen.Store(true)
	}
	return len(p), nil
}

func invokeTermuxClipboard(ctx context.Context, prefix, text string) error {
	if err := validateClipboardText(text); err != nil {
		return err
	}
	path, err := termuxClipboardHelper(prefix)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, path)
	configureClipboardProcess(cmd)
	cmd.WaitDelay = time.Second
	cmd.Dir = prefix
	cmd.Env = []string{
		"PATH=" + filepath.Join(prefix, "bin") + ":/system/bin",
		"PREFIX=" + prefix,
		"HOME=" + filepath.Join(filepath.Dir(prefix), "home"),
		"TMPDIR=" + filepath.Join(prefix, "tmp"),
		"LANG=C.UTF-8",
	}
	cmd.Stdin = strings.NewReader(text)
	var output clipboardOutput
	cmd.Stdout, cmd.Stderr = &output, &output
	err = cmd.Run()
	if ctx.Err() != nil {
		return errors.New("Termux clipboard write canceled or timed out; check the phone before retrying")
	}
	if err != nil || output.seen.Load() {
		return errors.New("Termux:API did not complete the clipboard request cleanly; check the add-on and Android policy before retrying")
	}
	return nil
}
