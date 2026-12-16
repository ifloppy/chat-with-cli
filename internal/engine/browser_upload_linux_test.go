//go:build linux

package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

func TestBrowserUploadTemporaryAtomicAndScoped(t *testing.T) {
	root, outside, state := t.TempDir(), t.TempDir(), t.TempDir()
	folder := filepath.Join(root, "folder")
	private := filepath.Join(root, "protected")
	for _, d := range []string{folder, private} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(root, "external")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(folder, filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Roots: []string{root}, ProtectedPaths: []string{private}, StateDir: state, AllowBrowserFiles: true, AllowFileWrite: true}
	off, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if off.BrowserUploadsAvailable() {
		t.Fatal("file read and write alone enabled browser uploads")
	}
	_ = off.Close()
	cfg.AllowBrowserUploads = true
	cfg.AllowFileWrite = false
	off, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if off.BrowserUploadsAvailable() {
		t.Fatal("upload flag granted file writes")
	}
	_ = off.Close()
	cfg.AllowFileWrite = true
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	scope := e.BrowserUploadContext(ctx)
	newReq := func(dir, name string, n int) protocol.BrowserUploadRequest {
		return protocol.BrowserUploadRequest{Phase: "begin", ID: protocol.NewID(), Root: 1, Path: dir, Name: name, Size: int64(n)}
	}
	for _, tgt := range [][2]string{{"external", "x"}, {"alias", "x"}, {"protected", "x"}, {"../", "x"}, {"folder", ".hidden"}, {"folder", "../x"}} {
		if _, err := e.browserUpload(scope, newReq(tgt[0], tgt[1], 1)); err == nil {
			t.Fatalf("accepted unsafe directory or part %q", tgt)
		}
	}
	data := bytes.Repeat([]byte{0x00, 0xef, 0xff, 0x83}, 70000)
	input := newReq("folder", "test.bin", len(data))
	if _, err := e.browserUpload(t.Context(), input); err == nil {
		t.Fatal("upload accepted outside enrolled connection scope")
	}
	if _, err := e.browserUpload(scope, input); err != nil {
		t.Fatal(err)
	}
	appendFile := func(id string, offset int, chunk []byte) {
		t.Helper()
		res, err := e.browserUpload(scope, protocol.BrowserUploadRequest{Phase: "chunk", ID: id, Offset: int64(offset), Chunk: chunk})
		if err != nil || res.Accepted != int64(offset+len(chunk)) {
			t.Fatalf("chunk ack=%#v %v", res, err)
		}
	}
	appendFile(input.ID, 0, data[:protocol.BrowserUploadChunkBytes])
	if files, err := os.ReadDir(folder); err != nil || len(files) != 0 {
		t.Fatal("partial file became visible")
	}
	if _, err := e.browserUpload(scope, protocol.BrowserUploadRequest{Phase: "chunk", ID: input.ID, Offset: 0, Chunk: []byte("duplicate")}); err == nil {
		t.Fatal("out-of-order chunk accepted")
	}
	appendFile(input.ID, protocol.BrowserUploadChunkBytes, data[protocol.BrowserUploadChunkBytes:])
	sum := sha256.Sum256(data)
	done := protocol.BrowserUploadRequest{Phase: "commit", ID: input.ID, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:]), CommitByUnixMilli: time.Now().Add(time.Second).UnixMilli()}
	res, err := e.browserUpload(scope, done)
	if err != nil || !res.Committed || res.SHA256 != done.SHA256 {
		t.Fatalf("commit=%v %v", res, err)
	}
	got, err := os.ReadFile(filepath.Join(folder, "test.bin"))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("committed data differs")
	}
	if _, err := e.browserUpload(scope, newReq("folder", "test.bin", 1)); err != errUploadConflict {
		t.Fatalf("existing target error=%v", err)
	}
	race := newReq("folder", "during.bin", len(data))
	if _, err := e.browserUpload(scope, race); err != nil {
		t.Fatal(err)
	}
	appendFile(race.ID, 0, data[:protocol.BrowserUploadChunkBytes])
	appendFile(race.ID, protocol.BrowserUploadChunkBytes, data[protocol.BrowserUploadChunkBytes:])
	if err := os.WriteFile(filepath.Join(folder, "during.bin"), []byte("already created"), 0600); err != nil {
		t.Fatal(err)
	}
	done.ID = race.ID
	if _, err := e.browserUpload(scope, done); err != errUploadConflict {
		t.Fatalf("late collision error=%v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(folder, "during.bin")); string(got) != "already created" {
		t.Fatal("late target was altered")
	}
	bad := newReq("folder", "bad.bin", 0)
	if _, err := e.browserUpload(scope, bad); err != nil {
		t.Fatal(err)
	}
	done.ID, done.Size, done.SHA256 = bad.ID, 0, hex.EncodeToString(make([]byte, 32))
	if _, err := e.browserUpload(scope, done); err == nil {
		t.Fatal("bad digest committed")
	}
	if _, err := os.Stat(filepath.Join(folder, "bad.bin")); !os.IsNotExist(err) {
		t.Fatal("bad upload was published")
	}
	expired := newReq("folder", "expired.bin", 0)
	if _, err := e.browserUpload(scope, expired); err != nil {
		t.Fatal(err)
	}
	zero := sha256.Sum256(nil)
	done.ID, done.SHA256, done.CommitByUnixMilli = expired.ID, hex.EncodeToString(zero[:]), time.Now().Add(-time.Second).UnixMilli()
	if _, err := e.browserUpload(scope, done); err == nil {
		t.Fatal("expired commit lease accepted")
	}
	abandoned := newReq("folder", "abandoned.bin", len(data))
	if _, err := e.browserUpload(scope, abandoned); err != nil {
		t.Fatal(err)
	}
	appendFile(abandoned.ID, 0, data[:128])
	cancel()
	s := scope.Value(browserUploadKey{}).(*browserUploadScope)
	for expiry := time.Now().Add(time.Second); ; {
		s.mu.Lock()
		jobs := len(s.jobs)
		s.mu.Unlock()
		if jobs == 0 {
			break
		}
		if time.Now().After(expiry) {
			t.Fatal("disconnection did not close the upload")
		}
		time.Sleep(time.Millisecond)
	}
	files, err := os.ReadDir(folder)
	if err != nil || len(files) != 2 {
		t.Fatalf("unexpected files after cancellation: %v %v", files, err)
	}
}
