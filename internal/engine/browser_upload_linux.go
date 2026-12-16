//go:build linux

package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"golang.org/x/sys/unix"
)

const uploadIdleLifetime = 90 * time.Second
const uploadHardLifetime = 10 * time.Minute

var errUploadUnavailable = errors.New("browser upload unavailable")

// Keep typed, fixed errors: these can be surfaced to the owner without
// exposing an agent path or operating-system diagnostics.
var errUploadConflict = errors.New("upload target already exists")
var errUploadStorage = errors.New("directory does not support safe temporary upload")

type browserUploadKey struct{}
type browserUploadScope struct {
	life context.Context
	mu   sync.Mutex
	jobs map[string]*browserUploadJob
}
type browserUploadJob struct {
	mu                sync.Mutex
	scope             *browserUploadScope
	id, dir, name     string
	parent            int
	tmp               *os.File
	sum               hash.Hash
	size, offset      int64
	expires, absolute time.Time
	timer             *time.Timer
	closed            bool
}

func (e *Engine) BrowserUploadsAvailable() bool {
	return e.cfg.AllowBrowserUploads && e.cfg.AllowFileWrite && e.BrowserFilesAvailable()
}

// Upload state is scoped to the enrolled Agent's current Relay connection.
// It is not retained across reconnects; anonymous files disappear on close.
func (e *Engine) BrowserUploadContext(ctx context.Context) context.Context {
	if !e.BrowserUploadsAvailable() {
		return ctx
	}
	life, stop, blocked := e.callContext(ctx)
	if blocked {
		return ctx
	}
	s := &browserUploadScope{life: life, jobs: make(map[string]*browserUploadJob)}
	context.AfterFunc(life, func() {
		defer stop()
		s.mu.Lock()
		jobs := make([]*browserUploadJob, 0, len(s.jobs))
		for _, j := range s.jobs {
			jobs = append(jobs, j)
		}
		s.mu.Unlock()
		for _, j := range jobs {
			j.mu.Lock()
			j.finishLocked()
			j.mu.Unlock()
		}
	})
	return context.WithValue(ctx, browserUploadKey{}, s)
}

func (j *browserUploadJob) finishLocked() {
	if j.closed {
		return
	}
	j.closed = true
	if j.timer != nil {
		j.timer.Stop()
	}
	_ = j.tmp.Close()
	_ = unix.Close(j.parent)
	j.scope.mu.Lock()
	if j.scope.jobs[j.id] == j {
		delete(j.scope.jobs, j.id)
	}
	j.scope.mu.Unlock()
}
func (j *browserUploadJob) expire() {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return
	}
	if left := time.Until(j.expires); left > 0 && j.scope.life.Err() == nil {
		j.timer.Reset(left)
		return
	}
	j.finishLocked()
}

func (e *Engine) beginUpload(ctx context.Context, s *browserUploadScope, in protocol.BrowserUploadRequest) (protocol.BrowserUploadReply, error) {
	var out protocol.BrowserUploadReply
	if in.Root < 1 || in.Root > min(len(e.roots), protocol.BrowserRootsLimit) || len(in.Path) > protocol.BrowserPathLimit ||
		in.Size < 0 || in.Size > protocol.MaxBrowserUploadBytes || !browserVisibleComponent(in.Name) {
		return out, errUploadUnavailable
	}
	if in.Path != "" {
		for _, p := range strings.Split(in.Path, "/") {
			if !browserVisibleComponent(p) || shouldSkipDir(p) {
				return out, errUploadUnavailable
			}
		}
	}
	root := e.roots[in.Root-1]
	dir := filepath.Join(root, filepath.FromSlash(in.Path))
	target := filepath.Join(dir, in.Name)
	if e.isProtectedPath(root) || e.isProtectedPath(dir) || e.isProtectedPath(target) {
		return out, errUploadUnavailable
	}
	parent, name, canonical, err := e.secureParent(target, false)
	if err != nil {
		return out, errUploadUnavailable
	}
	if canonical != target || name != in.Name || !pathWithin(root, canonical) {
		_ = unix.Close(parent)
		return out, errUploadUnavailable
	}
	var stat unix.Stat_t
	if err := unix.Fstatat(parent, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		_ = unix.Close(parent)
		return out, errUploadConflict
	} else if !errors.Is(err, unix.ENOENT) {
		_ = unix.Close(parent)
		return out, errUploadUnavailable
	}
	// No named fallback. A crash, timeout or disconnect cannot leave a
	// partial upload in the user's directory or become an overwrite.
	fd, err := unix.Openat(parent, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if err != nil {
		_ = unix.Close(parent)
		return out, errUploadStorage
	}
	f := os.NewFile(uintptr(fd), "anonymous browser upload")
	if err := e.checkContext(ctx); err != nil {
		_ = f.Close()
		_ = unix.Close(parent)
		return out, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.jobs) >= 2 || s.jobs[in.ID] != nil || s.life.Err() != nil {
		_ = f.Close()
		_ = unix.Close(parent)
		return out, errUploadUnavailable
	}
	now := time.Now()
	j := &browserUploadJob{scope: s, id: in.ID, dir: dir, name: name, parent: parent, tmp: f, sum: sha256.New(), size: in.Size, expires: now.Add(uploadIdleLifetime), absolute: now.Add(uploadHardLifetime)}
	s.jobs[in.ID] = j
	j.timer = time.AfterFunc(uploadIdleLifetime, j.expire)
	return out, nil
}

func (e *Engine) browserUpload(ctx context.Context, in protocol.BrowserUploadRequest) (protocol.BrowserUploadReply, error) {
	out := protocol.BrowserUploadReply{}
	id, ok := protocol.NormalizeDeviceID(in.ID)
	s, scope := ctx.Value(browserUploadKey{}).(*browserUploadScope)
	if !ok || id != in.ID || !scope || s == nil || s.life.Err() != nil || !e.BrowserUploadsAvailable() {
		return out, errUploadUnavailable
	}
	if in.Phase == "begin" {
		return e.beginUpload(ctx, s, in)
	}
	s.mu.Lock()
	j := s.jobs[in.ID]
	s.mu.Unlock()
	if j == nil {
		if in.Phase == "cancel" {
			return out, nil
		}
		return out, errUploadUnavailable
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed || s.life.Err() != nil || !time.Now().Before(j.expires) {
		j.finishLocked()
		return out, errUploadUnavailable
	}
	out.Accepted = j.offset
	if in.Phase == "cancel" {
		j.finishLocked()
		return out, nil
	}
	if err := e.checkContext(ctx); err != nil {
		j.finishLocked()
		return out, err
	}
	switch in.Phase {
	case "chunk":
		if len(in.Chunk) == 0 || len(in.Chunk) > protocol.BrowserUploadChunkBytes ||
			in.Offset != j.offset || int64(len(in.Chunk)) > j.size-j.offset {
			return out, errors.New("unexpected upload chunk")
		}
		n, err := j.tmp.Write(in.Chunk)
		if err != nil || n != len(in.Chunk) {
			j.finishLocked()
			return out, errUploadStorage
		}
		_, _ = j.sum.Write(in.Chunk)
		j.offset += int64(n)
		j.expires = time.Now().Add(uploadIdleLifetime)
		if j.absolute.Before(j.expires) {
			j.expires = j.absolute
		}
		j.timer.Reset(time.Until(j.expires))
		out.Accepted = j.offset
		return out, nil
	case "commit":
		defer j.finishLocked()
		digest := hex.EncodeToString(j.sum.Sum(nil))
		if j.offset != j.size || in.Size != j.size || in.SHA256 != digest {
			return out, errors.New("upload size or checksum mismatch")
		}
		if err := j.tmp.Sync(); err != nil {
			return out, errUploadStorage
		}
		current, err := fdCanonicalPath(j.parent)
		if err != nil || current != j.dir || e.isProtectedPath(current) || e.isProtectedPath(filepath.Join(current, j.name)) {
			return out, errUploadUnavailable
		}
		// The short commit lease and current connection/local emergency switch
		// are rechecked immediately before the single atomic no-replace operation.
		now := time.Now()
		commitBy := time.UnixMilli(in.CommitByUnixMilli)
		if !commitBy.After(now) || commitBy.After(now.Add(20*time.Second)) || !now.Before(j.expires) || s.life.Err() != nil {
			return out, errUploadUnavailable
		}
		if err := e.checkContext(ctx); err != nil {
			return out, err
		}
		procLink := fmt.Sprintf("/proc/self/fd/%d", j.tmp.Fd())
		if err := unix.Linkat(unix.AT_FDCWD, procLink, j.parent, j.name, unix.AT_SYMLINK_FOLLOW); err != nil {
			if errors.Is(err, unix.EEXIST) {
				return out, errUploadConflict
			}
			return out, errUploadStorage
		}
		// The link is already visible. Do not report a definite failure if the
		// directory sync cannot be confirmed after the irreversible operation.
		_ = unix.Fsync(j.parent)
		out.Committed, out.SHA256 = true, digest
		return out, nil
	default:
		return out, errUploadUnavailable
	}
}
