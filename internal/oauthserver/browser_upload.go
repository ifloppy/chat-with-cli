package oauthserver

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/authzctx"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

//go:embed browser_upload.js
var browserUploadScript []byte

const browserUploadMaxJobs = 8
const browserUploadMaxPerOwner = 2
const browserUploadLifetime = 10 * time.Minute
const browserUploadIdle = 80 * time.Second

type browserWebUpload struct {
	mu           sync.Mutex
	permit       browserDevicePermit
	id           string
	size, offset int64
	sum          hash.Hash
	expires      time.Time
	last         atomic.Int64
}
type browserUploadJobs struct {
	mu   sync.Mutex
	jobs map[string]*browserWebUpload
}

type webUploadStart struct {
	Root int    `json:"root"`
	Path string `json:"path"`
	Name string `json:"name"`
	Size int64  `json:"size"`
}

func oneHeader(r *http.Request, key string) string {
	values := r.Header.Values(key)
	if len(values) != 1 {
		return ""
	}
	return values[0]
}

func (p *browserDevicePage) uploadRequest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	s := p.server
	id := r.PathValue("id")
	canonical, ok := protocol.NormalizeDeviceID(id)
	if !ok || canonical != id {
		http.NotFound(w, r)
		return
	}
	route := "id/" + id
	h := workbenchBrowserHandle(r)
	s.mu.Lock()
	owner := s.browserDeviceOwnerLocked(h, route, time.Now())
	s.mu.Unlock()
	if owner == "" {
		http.NotFound(w, r)
		return
	}
	if r.URL.RawQuery != "" || oneHeader(r, "Origin") != s.base.Scheme+"://"+s.base.Host ||
		!hmac.Equal([]byte(oneHeader(r, "X-CWC-CSRF-Token")), []byte(p.csrf(h))) {
		http.Error(w, "invalid upload request", http.StatusForbidden)
		return
	}
	if !p.broker.DeviceSupportsFeature(route, protocol.FeatureBrowserUpload) {
		http.Error(w, "device upload not enabled", http.StatusConflict)
		return
	}
	if !s.allowRate(r, "browser-upload", 512, time.Minute) || !s.allowRate(r, "browser-upload-"+owner, 300, time.Minute) {
		rateLimited(w, 60)
		return
	}
	phase := oneHeader(r, "X-CWC-Upload-Phase")
	if phase == "begin" || phase == "chunk" {
		ioController := http.NewResponseController(w)
		if ioController.SetReadDeadline(time.Now().Add(45*time.Second)) == nil {
			defer ioController.SetReadDeadline(time.Time{})
		}
	}
	permit := browserDevicePermit{s, h, owner, route, protocol.MethodBrowserUpload}
	switch phase {
	case "begin":
		p.beginWebUpload(w, r, permit)
	case "chunk", "commit", "cancel":
		p.continueWebUpload(w, r, permit, phase)
	default:
		http.Error(w, "invalid upload phase", http.StatusBadRequest)
	}
}

func (p *browserDevicePage) startJob(permit browserDevicePermit, size int64) (*browserWebUpload, bool) {
	now := time.Now()
	p.uploads.mu.Lock()
	defer p.uploads.mu.Unlock()
	count := 0
	for id, j := range p.uploads.jobs {
		if !j.expires.After(now) || j.last.Load() < now.Add(-browserUploadIdle).UnixMilli() {
			delete(p.uploads.jobs, id)
			continue
		}
		if j.permit.owner == permit.owner {
			count++
		}
	}
	if count >= browserUploadMaxPerOwner || len(p.uploads.jobs) >= browserUploadMaxJobs {
		return nil, false
	}
	id := protocol.NewID()
	j := &browserWebUpload{permit: permit, id: id, size: size, sum: sha256.New(), expires: now.Add(browserUploadLifetime)}
	j.last.Store(now.UnixMilli())
	p.uploads.jobs[id] = j
	return j, true
}
func (p *browserDevicePage) dropJob(j *browserWebUpload) {
	p.uploads.mu.Lock()
	if p.uploads.jobs[j.id] == j {
		delete(p.uploads.jobs, j.id)
	}
	p.uploads.mu.Unlock()
}
func (p *browserDevicePage) uploadCall(ctx context.Context, permit browserDevicePermit, in protocol.BrowserUploadRequest) (protocol.BrowserUploadReply, error) {
	var out protocol.BrowserUploadReply
	if !permit.valid() {
		return out, errors.New("upload authorization expired")
	}
	raw, err := json.Marshal(in)
	if err != nil || len(raw) > protocol.MaxBrowserUploadRPCBytes {
		return out, errors.New("invalid upload chunk")
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	ctx = authzctx.WithUserID(ctx, permit.owner)
	ctx = authzctx.WithChecker(ctx, permit.valid)
	ctx = context.WithValue(ctx, browserDevicePermitKey{}, permit)
	ctx = context.WithValue(ctx, usageTargetKey{}, usageTarget{route: permit.route, payer: permit.owner})
	reply, err := p.broker.BrowserDeviceCall(ctx, permit.route, permit.method, raw)
	if !permit.valid() {
		return out, errors.New("upload authorization expired")
	}
	if err != nil {
		return out, err
	}
	if len(reply) > 1024 || json.Unmarshal(reply, &out) != nil {
		return protocol.BrowserUploadReply{}, errors.New("invalid upload reply")
	}
	return out, nil
}
func writeUploadError(w http.ResponseWriter, err error, commit bool) {
	switch err.Error() {
	case "upload target already exists":
		writeJSON(w, http.StatusConflict, map[string]string{"error": "conflict"})
	case "directory does not support safe temporary upload":
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "storage"})
	case "upload authorization expired":
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "revoked"})
	case "device owner quota exhausted or request billing route unavailable":
		writeJSON(w, http.StatusPaymentRequired, map[string]string{"error": "quota"})
	default:
		status := http.StatusBadGateway
		message := "failed"
		if commit {
			message = "unconfirmed"
		}
		writeJSON(w, status, map[string]string{"error": message})
	}
}
func (p *browserDevicePage) beginWebUpload(w http.ResponseWriter, r *http.Request, permit browserDevicePermit) {
	if oneHeader(r, "Content-Type") != "application/json" {
		http.Error(w, "invalid upload metadata", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var in webUploadStart
	var extra any
	if decoder.Decode(&in) != nil || decoder.Decode(&extra) != io.EOF || in.Root < 1 || in.Root > protocol.BrowserRootsLimit ||
		len(in.Path) > protocol.BrowserPathLimit || len(in.Name) == 0 || len(in.Name) > 255 || in.Size < 0 || in.Size > protocol.MaxBrowserUploadBytes {
		http.Error(w, "invalid upload metadata", http.StatusBadRequest)
		return
	}
	j, ok := p.startJob(permit, in.Size)
	if !ok {
		rateLimited(w, 5)
		return
	}
	q := protocol.BrowserUploadRequest{Phase: "begin", ID: j.id, Root: in.Root, Path: in.Path, Name: in.Name, Size: in.Size}
	if _, err := p.uploadCall(r.Context(), permit, q); err != nil {
		p.dropJob(j)
		writeUploadError(w, err, false)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"upload_id": j.id, "chunk_bytes": protocol.BrowserUploadChunkBytes, "accepted": 0})
}
func (p *browserDevicePage) continueWebUpload(w http.ResponseWriter, r *http.Request, permit browserDevicePermit, phase string) {
	id := oneHeader(r, "X-CWC-Upload-ID")
	p.uploads.mu.Lock()
	j := p.uploads.jobs[id]
	p.uploads.mu.Unlock()
	if j == nil || j.permit != permit {
		http.NotFound(w, r)
		return
	}
	if !j.mu.TryLock() {
		http.Error(w, "upload busy", http.StatusConflict)
		return
	}
	defer j.mu.Unlock()
	// A completed or removed ID cannot be replayed by a request that looked
	// it up immediately before completion.
	p.uploads.mu.Lock()
	live := p.uploads.jobs[id] == j
	p.uploads.mu.Unlock()
	now := time.Now()
	if !live || !j.expires.After(now) || j.last.Load() < now.Add(-browserUploadIdle).UnixMilli() {
		p.dropJob(j)
		http.NotFound(w, r)
		return
	}
	if phase != "chunk" && r.ContentLength != 0 {
		http.Error(w, "unexpected upload body", http.StatusBadRequest)
		return
	}
	q := protocol.BrowserUploadRequest{Phase: phase, ID: id}
	if phase == "chunk" {
		offset, err := strconv.ParseInt(oneHeader(r, "X-CWC-Upload-Offset"), 10, 64)
		if err != nil || offset != j.offset || oneHeader(r, "Content-Type") != "application/octet-stream" {
			http.Error(w, "unexpected upload offset", http.StatusConflict)
			return
		}
		size := r.ContentLength
		if size == 0 || size > protocol.BrowserUploadChunkBytes || size > j.size-j.offset {
			http.Error(w, "invalid upload chunk size", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, protocol.BrowserUploadChunkBytes)
		data, err := io.ReadAll(r.Body)
		if err != nil || len(data) == 0 || int64(len(data)) > j.size-j.offset || (size >= 0 && int64(len(data)) != size) {
			http.Error(w, "invalid upload data", http.StatusBadRequest)
			return
		}
		q.Chunk, q.Offset = data, offset
	}
	if phase == "commit" {
		if j.size != j.offset {
			http.Error(w, "upload incomplete", http.StatusConflict)
			return
		}
		q.Size = j.size
		q.SHA256 = hex.EncodeToString(j.sum.Sum(nil))
		if !permit.valid() {
			p.dropJob(j)
			writeUploadError(w, errors.New("upload authorization expired"), false)
			return
		}
		// The actual device also checks this final, bounded commit permit; its
		// parent connection and local kill switch must still be live.
		deadline := time.Now().Add(8 * time.Second)
		if j.expires.Before(deadline) {
			deadline = j.expires
		}
		q.CommitByUnixMilli = deadline.UnixMilli()
	}
	result, err := p.uploadCall(r.Context(), permit, q)
	if err != nil {
		if phase != "chunk" {
			p.dropJob(j)
		}
		writeUploadError(w, err, phase == "commit")
		return
	}
	if phase == "chunk" {
		next := j.offset + int64(len(q.Chunk))
		if result.Accepted != next {
			writeUploadError(w, errors.New("unexpected device upload progress"), false)
			return
		}
		j.offset = next
		_, _ = j.sum.Write(q.Chunk)
		j.last.Store(time.Now().UnixMilli())
	}
	if phase == "commit" {
		p.dropJob(j)
		if !result.Committed || result.Accepted != j.size || result.SHA256 != q.SHA256 {
			writeUploadError(w, errors.New("upload not confirmed"), true)
			return
		}
	}
	if phase == "cancel" {
		p.dropJob(j)
	}
	writeJSON(w, http.StatusOK, result)
}
