//go:build linux

package engine

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

func TestBrowserUploadExactSizeLimit(t *testing.T) {
	root := t.TempDir()
	e, err := New(Config{Roots: []string{root}, StateDir: t.TempDir(), AllowFileWrite: true, AllowBrowserFiles: true, AllowBrowserUploads: true})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx := e.BrowserUploadContext(t.Context())
	req := protocol.BrowserUploadRequest{Phase: "begin", ID: protocol.NewID(), Root: 1, Name: "test-limit.bin", Size: protocol.MaxBrowserUploadBytes + 1}
	if _, err := e.browserUpload(ctx, req); err == nil {
		t.Fatal("over-limit upload accepted")
	}
	req.Size--
	if _, err := e.browserUpload(ctx, req); err != nil {
		t.Fatal(err)
	}
	chunk := bytes.Repeat([]byte{0, 255, 42, 19}, protocol.BrowserUploadChunkBytes/4)
	digest := sha256.New()
	for offset := int64(0); offset < req.Size; offset += int64(len(chunk)) {
		ack, err := e.browserUpload(ctx, protocol.BrowserUploadRequest{Phase: "chunk", ID: req.ID, Offset: offset, Chunk: chunk})
		if err != nil || ack.Accepted != offset+int64(len(chunk)) {
			t.Fatalf("offset %d: %+v %v", offset, ack, err)
		}
		_, _ = digest.Write(chunk)
	}
	ack, err := e.browserUpload(ctx, protocol.BrowserUploadRequest{Phase: "commit", ID: req.ID, Size: req.Size, SHA256: hex.EncodeToString(digest.Sum(nil)), CommitByUnixMilli: time.Now().Add(time.Second).UnixMilli()})
	if err != nil || !ack.Committed {
		t.Fatalf("commit %+v %v", ack, err)
	}
	if info, err := os.Stat(filepath.Join(root, req.Name)); err != nil || info.Size() != protocol.MaxBrowserUploadBytes {
		t.Fatalf("32 MiB file missing: %v %v", info, err)
	}
}
