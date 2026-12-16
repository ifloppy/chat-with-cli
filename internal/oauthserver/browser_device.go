package oauthserver

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/authzctx"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"github.com/ifloppy/chat-with-cli/internal/relay"
)

type browserDevicePermitKey struct{}
type browserDevicePermit struct {
	server                       *Server
	handle, owner, route, method string
}

// Separate browser authority: a shared device, another owner's account,
// a legacy unbound Agent or an MCP bearer token does not grant these tools.
func (s *Server) browserDeviceOwnerLocked(handle, route string, now time.Time) string {
	rec, exists := s.sessions[handle]
	_, recovery := s.ephemeralSessions[handle]
	if handle == "" || !exists || recovery || s.persistenceFault || s.killSwitch || !s.agentEnabled ||
		rec.Expires <= now.Unix() || s.devices[route] != rec.UserID || !s.activeUserLocked(rec.UserID) ||
		!s.deviceAccessLocked(rec.UserID, route, "mcp", now) {
		return ""
	}
	device := s.deviceRecords[route]
	pub, err := deviceidentity.DecodePublicKey(device.DevicePublicKey)
	if err != nil {
		return ""
	}
	id, err := deviceidentity.IDFromPublicKey(pub)
	if err != nil || route != "id/"+id || device.ID != id || device.OwnerID != rec.UserID {
		return ""
	}
	return rec.UserID
}

func (p browserDevicePermit) valid() bool {
	p.server.mu.Lock()
	defer p.server.mu.Unlock()
	return p.owner != "" && p.owner == p.server.browserDeviceOwnerLocked(p.handle, p.route, time.Now())
}

type browserDeviceCaller interface {
	DeviceSupportsFeature(device, feature string) bool
	BrowserDeviceCall(context.Context, string, string, json.RawMessage) (json.RawMessage, error)
}

type browserDevicePage struct {
	server  *Server
	broker  browserDeviceCaller
	key     []byte
	active  chan struct{}
	uploads browserUploadJobs
}

func (s *Server) RegisterBrowserDevices(mux *http.ServeMux, b *relay.Broker) {
	newBrowserDevicePage(s, b).register(mux)
}

func (p *browserDevicePage) register(mux *http.ServeMux) {
	mux.Handle("GET /account/device-tools/{id}", p)
	mux.Handle("POST /account/device-tools/{id}", p)
	mux.HandleFunc("POST /account/device-tools/{id}/upload", p.uploadRequest)
	mux.HandleFunc("GET /assets/browser-upload.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(browserUploadScript)
	})
}

func newBrowserDevicePage(s *Server, b browserDeviceCaller) *browserDevicePage {
	return &browserDevicePage{server: s, broker: b, key: []byte(randomToken(32)), active: make(chan struct{}, 4), uploads: browserUploadJobs{jobs: make(map[string]*browserWebUpload)}}
}

func (p *browserDevicePage) csrf(handle string) string {
	mac := hmac.New(sha256.New, p.key)
	_, _ = mac.Write([]byte(handle))
	return hex.EncodeToString(mac.Sum(nil))
}

type browserRootOption struct {
	ID   int
	Name string
}
type browserDisplayEntry struct {
	Name, Child string
	Directory   bool
}
type browserDeviceView struct {
	Locale, Action                                      string
	Name, CSRF, Path, Parent, CPU, Memory, Message      string
	Root                                                int
	Resources, Files, HasResources, HasFiles, Truncated bool
	Roots                                               []browserRootOption
	Entries                                             []browserDisplayEntry
	Upload                                              bool
	UploadLimit                                         int
	RootLabel                                           string
}

func (p *browserDevicePage) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s := p.server
	id, ok := protocol.NormalizeDeviceID(r.PathValue("id"))
	if !ok || id != r.PathValue("id") {
		http.NotFound(w, r)
		return
	}
	route := "id/" + id
	handle := workbenchBrowserHandle(r)
	now := time.Now()
	s.mu.Lock()
	owner := s.browserDeviceOwnerLocked(handle, route, now)
	name := s.deviceRecords[route].DisplayName
	s.mu.Unlock()
	if owner == "" {
		http.NotFound(w, r)
		return
	}
	locale := uiLocale(r)
	if locale == "auto" {
		locale = "en-US"
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Accept-Language"))), "zh") {
			locale = "zh-CN"
		}
	}
	page := browserDeviceView{Name: name, CSRF: p.csrf(handle), Locale: locale, Action: "/account/device-tools/" + id}
	page.Resources = p.broker.DeviceSupportsFeature(route, protocol.FeatureBrowserResources)
	page.Files = p.broker.DeviceSupportsFeature(route, protocol.FeatureBrowserFiles)
	page.Upload = page.Files && p.broker.DeviceSupportsFeature(route, protocol.FeatureBrowserUpload)
	page.UploadLimit = protocol.MaxBrowserUploadBytes
	if r.Method == http.MethodPost {
		origins := r.Header.Values("Origin")
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if len(origins) != 1 || origins[0] != s.base.Scheme+"://"+s.base.Host ||
			r.URL.RawQuery != "" || r.ParseForm() != nil || len(r.PostForm["csrf_token"]) != 1 ||
			!hmac.Equal([]byte(r.PostForm.Get("csrf_token")), []byte(page.CSRF)) ||
			len(r.PostForm["action"]) != 1 {
			http.Error(w, "invalid device-tools form", http.StatusForbidden)
			return
		}
		if !s.allowRate(r, "browser-device", 48, time.Minute) || !s.allowRate(r, "browser-device-"+owner, 18, time.Minute) {
			rateLimited(w, 60)
			return
		}
		var method string
		raw := json.RawMessage("{}")
		switch r.PostForm.Get("action") {
		case "resources":
			if !page.Resources {
				http.Error(w, "resource probe unavailable", http.StatusConflict)
				return
			}
			method = protocol.MethodBrowserResources
		case "files":
			if !page.Files {
				http.Error(w, "file browser unavailable", http.StatusConflict)
				return
			}
			method = protocol.MethodBrowserFiles
			root, err := strconv.Atoi(r.PostForm.Get("root"))
			path := r.PostForm.Get("path")
			if err != nil || len(r.PostForm["root"]) != 1 || len(r.PostForm["path"]) != 1 || root < 0 ||
				root > protocol.BrowserRootsLimit || len(path) > protocol.BrowserPathLimit || (root == 0 && path != "") {
				http.Error(w, "invalid directory", http.StatusBadRequest)
				return
			}
			page.Root, page.Path = root, path
			if i := strings.LastIndexByte(path, '/'); i >= 0 {
				page.Parent = path[:i]
			}
			raw, _ = json.Marshal(protocol.BrowserFilesQuery{Root: root, Path: path})
		default:
			http.Error(w, "unknown device tool", http.StatusBadRequest)
			return
		}
		permit := browserDevicePermit{s, handle, owner, route, method}
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		defer cancel()
		ctx = authzctx.WithUserID(ctx, owner)
		ctx = authzctx.WithChecker(ctx, permit.valid)
		ctx = context.WithValue(ctx, browserDevicePermitKey{}, permit)
		ctx = context.WithValue(ctx, usageTargetKey{}, usageTarget{route: route, payer: owner})
		select {
		case p.active <- struct{}{}:
			defer func() { <-p.active }()
		default:
			rateLimited(w, 2)
			return
		}
		reply, err := p.broker.BrowserDeviceCall(ctx, route, method, raw)
		if !permit.valid() {
			http.NotFound(w, r)
			return
		}
		if err != nil || len(reply) > 192<<10 || page.acceptReply(method, reply) != nil {
			page.Message = "Device could not complete the request. Confirm it is online and try again."
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	// A same-origin navigation POST must retain Origin; no referrer leaves the site.
	w.Header().Set("Referrer-Policy", "same-origin")
	csp := "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
	if page.Upload && page.HasFiles && page.Root > 0 && page.RootLabel != "" {
		csp += "; script-src 'self'; connect-src 'self'"
	}
	w.Header().Set("Content-Security-Policy", csp)
	if err := executeSecurityTemplate(w, r, browserDeviceTemplate, page); err != nil {
		http.Error(w, "device page unavailable", http.StatusInternalServerError)
	}
}

func (p *browserDeviceView) acceptReply(method string, reply json.RawMessage) error {
	if method == protocol.MethodBrowserResources {
		var d protocol.BrowserResourceSnapshot
		if err := json.Unmarshal(reply, &d); err != nil {
			return err
		}
		if d.MemoryAvailable > d.MemoryTotal || (d.CPUPercent != nil && (*d.CPUPercent < 0 || *d.CPUPercent > 100)) {
			return errors.New("invalid resource counters")
		}
		p.CPU, p.Memory = "Unavailable", "Unavailable"
		if d.CPUPercent != nil {
			p.CPU = fmt.Sprintf("%.1f%%", *d.CPUPercent)
		}
		if d.MemoryTotal > 0 {
			used := d.MemoryTotal - d.MemoryAvailable
			p.Memory = fmt.Sprintf("%s / %s (%.1f%%)", formatUsageBytes(int64(min(used, 1<<60))), formatUsageBytes(int64(min(d.MemoryTotal, 1<<60))), 100*float64(used)/float64(d.MemoryTotal))
		}
		p.HasResources = true
		return nil
	}
	var d protocol.BrowserFilesSnapshot
	if err := json.Unmarshal(reply, &d); err != nil {
		return err
	}
	if len(d.Roots) > protocol.BrowserRootsLimit || len(d.Entries) > protocol.BrowserDirectoryLimit {
		return errors.New("directory is too large")
	}
	for i, name := range d.Roots {
		if name != "" && len(name) <= 4096 {
			p.Roots = append(p.Roots, browserRootOption{i + 1, name})
			if i+1 == p.Root {
				p.RootLabel = name
			}
		}
	}
	for _, e := range d.Entries {
		if len(e.Name) == 0 || len(e.Name) > 255 || strings.HasPrefix(e.Name, ".") || strings.ContainsAny(e.Name, "/\\:") {
			continue
		}
		child := e.Name
		if p.Path != "" {
			child = p.Path + "/" + e.Name
		}
		p.Entries = append(p.Entries, browserDisplayEntry{e.Name, child, e.Directory && len(child) <= protocol.BrowserPathLimit})
	}
	p.Truncated, p.HasFiles = d.Truncated, true
	return nil
}

var browserDeviceZH = map[string]string{
	"My devices":      "我的设备",
	"Upload one file": "上传单个文件",
	"Choose one file or drop it here (up to 32 MiB).": "选择或拖入一个文件（最多 32 MiB）。",
	"Upload":                       "上传",
	"Cancel upload":                "取消上传",
	"Destination":                  "目标目录",
	"No file will be overwritten.": "不会覆盖任何文件。",
	"Uploads require a compatible Agent with explicit file-upload permission.": "上传需要新版 Agent，并在设备端明确启用文件上传权限。",
	"Device tools":          "设备工具",
	"System resources":      "系统资源",
	"Sample CPU and memory": "查看 CPU 和内存",
	"Memory":                "内存",
	"Unavailable":           "不可用",
	"Some operating systems restrict access to host counters.":              "部分系统限制读取设备资源数据。",
	"Resource sampling requires a connected Agent supporting this feature.": "需要连接支持此功能的 Agent。",
	"Remote files":         "远程文件",
	"Approved roots":       "已授权目录",
	"Go up":                "返回上一级",
	"Refresh folder":       "刷新目录",
	"Folder":               "目录",
	"File":                 "文件",
	"Name":                 "名称",
	"Type":                 "类型",
	"No visible entries.":  "没有可显示的条目。",
	"No approved folders.": "没有已授权目录。",
	"Directory view is capped at the first 200 entries.":                                   "目录视图仅显示前 200 个条目。",
	"Browse approved folders. Hidden files, links and remote file contents are not shown.": "浏览已授权目录。不显示隐藏文件、链接或远程文件内容。",
	"Remote folder browsing is disabled until enabled on the device.":                      "请在设备端启用远程目录浏览。",
	"Device could not complete the request. Confirm it is online and try again.":           "设备未完成请求。请确认设备在线后重试。",
}

func (p browserDeviceView) Text(label string) string {
	if p.Locale == "zh-CN" && browserDeviceZH[label] != "" {
		return browserDeviceZH[label]
	}
	return label
}

var browserDeviceTemplate = template.Must(template.New("browser-device").Parse(`<!doctype html>
<html lang="{{.Locale}}" data-admin="false"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Device tools · Chat with CLI</title></head>
<body><div class="page compact"><header class="topbar"><a class="brand" href="/account">Chat with CLI</a><nav class="nav"><a href="/account">{{$.Text "My devices"}}</a></nav></header>
<main><div class="page-header"><span class="eyebrow">{{$.Text "Device tools"}}</span><h1>{{.Name}}</h1></div>
{{if .Message}}<p class="warning" role="status">{{$.Text .Message}}</p>{{end}}
<section class="surface" id="device-resources"><div class="section-heading"><h2>{{$.Text "System resources"}}</h2></div>
{{if .Resources}}
<form method="post" action="{{$.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="tonal" name="action" value="resources" type="submit">{{$.Text "Sample CPU and memory"}}</button></form>
{{if .HasResources}}<div class="usage-meter"><div><span>CPU</span><strong>{{$.Text .CPU}}</strong></div><div><span>{{$.Text "Memory"}}</span><strong>{{$.Text .Memory}}</strong></div></div><p class="muted">{{$.Text "Some operating systems restrict access to host counters."}}</p>{{end}}
{{else}}<p class="muted">{{$.Text "Resource sampling requires a connected Agent supporting this feature."}}</p>{{end}}</section>
<section class="surface table-card" id="device-files"><div class="section-heading table-intro"><h2>{{$.Text "Remote files"}}</h2></div>
{{if .Files}}
<p>{{$.Text "Browse approved folders. Hidden files, links and remote file contents are not shown."}}</p>
<form class="inline" method="post" action="{{$.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="root" value="0"><input type="hidden" name="path" value=""><button class="tonal" name="action" value="files" type="submit">{{$.Text "Approved roots"}}</button></form>
{{if .HasFiles}}
{{if .Root}}<p><code>/{{.Path}}</code></p>
{{if and .Upload .RootLabel}}
<section class="surface" id="device-upload">
<h3>{{$.Text "Upload one file"}}</h3>
<p>{{$.Text "Destination"}}: <code>{{.RootLabel}}/{{.Path}}</code></p>
<form data-cwc-upload data-url="{{.Action}}/upload" data-csrf="{{.CSRF}}" data-root="{{.Root}}" data-dir="{{.Path}}" data-max="{{.UploadLimit}}">
<label class="field-help" data-upload-drop>{{$.Text "Choose one file or drop it here (up to 32 MiB)."}} <input aria-label="{{$.Text "Upload one file"}}" type="file"></label>
<p class="muted">{{$.Text "No file will be overwritten."}}</p>
<button class="primary" data-upload-start type="submit" disabled>{{$.Text "Upload"}}</button>
<button class="outlined" data-upload-cancel type="button" disabled>{{$.Text "Cancel upload"}}</button>
<div><progress aria-label="{{$.Text "Upload"}}" max="1" value="0"></progress></div><p data-upload-status role="status" aria-live="polite"></p>
</form>
</section>
<script defer src="/assets/browser-upload.js"></script>
{{else}}<p class="muted">{{$.Text "Uploads require a compatible Agent with explicit file-upload permission."}}</p>{{end}}
<form class="inline" method="post" action="{{$.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="root" value="{{.Root}}"><input type="hidden" name="path" value="{{.Parent}}"><button class="outlined" name="action" value="files" type="submit">{{$.Text "Go up"}}</button></form>
<form class="inline" method="post" action="{{$.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="root" value="{{.Root}}"><input type="hidden" name="path" value="{{.Path}}"><button class="outlined" name="action" value="files" type="submit">{{$.Text "Refresh folder"}}</button></form>
{{if .Truncated}}<p class="muted">{{$.Text "Directory view is capped at the first 200 entries."}}</p>{{end}}
<div class="table-wrap"><table><thead><tr><th>{{$.Text "Name"}}</th><th>{{$.Text "Type"}}</th></tr></thead><tbody>{{range .Entries}}<tr><td>{{if .Directory}}<form class="inline" method="post" action="{{$.Action}}"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="root" value="{{$.Root}}"><input type="hidden" name="path" value="{{.Child}}"><button class="text" name="action" value="files" type="submit">{{.Name}}</button></form>{{else}}{{.Name}}{{end}}</td><td>{{if .Directory}}<span>{{$.Text "Folder"}}</span>{{else}}<span>{{$.Text "File"}}</span>{{end}}</td></tr>{{else}}<tr><td colspan="2">{{$.Text "No visible entries."}}</td></tr>{{end}}</tbody></table></div>
{{else}}<ul>{{range .Roots}}<li><form class="inline" method="post" action="{{$.Action}}"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="root" value="{{.ID}}"><input type="hidden" name="path" value=""><button class="text" name="action" value="files" type="submit">{{.Name}}</button></form></li>{{else}}<li>{{$.Text "No approved folders."}}</li>{{end}}</ul>{{end}}
{{end}}
{{else}}<p class="muted">{{$.Text "Remote folder browsing is disabled until enabled on the device."}}</p>{{end}}
</section></main></div></body></html>`))
