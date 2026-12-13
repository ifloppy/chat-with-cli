package oauthserver

import (
	"errors"
	"html/template"
	"net/http"
	"slices"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"github.com/ifloppy/chat-with-cli/internal/relay"
)

// Deliberately independent of public workbench invitations. Only this
// preconfigured account/device can request a session; each request needs
// a valid owner session and a fresh decision on the actual device.
type HostTerminalConfig struct {
	Enabled        bool
	OwnerID, Route string
}

func (s *Server) RegisterHostTerminal(mux *http.ServeMux, b *relay.Broker, pin HostTerminalConfig) error {
	if !pin.Enabled {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.deviceRecords[pin.Route]
	key, err := deviceidentity.DecodePublicKey(record.DevicePublicKey)
	id, idErr := deviceidentity.IDFromPublicKey(key)
	if mux == nil || b == nil || s.hostTerminal.Enabled || s.cfg.Mode != ModePublic || !s.cfg.ModeConfigured ||
		s.cfg.AllowLegacyUnboundAgents || s.base.Scheme != "https" || s.stateLease == nil ||
		pin.OwnerID == "" || err != nil || idErr != nil || record.ID != id || pin.Route != "id/"+id ||
		record.OwnerID != pin.OwnerID || s.devices[pin.Route] != pin.OwnerID || s.users[pin.OwnerID].ID != pin.OwnerID {
		return errors.New("host terminal requires a pinned public HTTPS Relay with single-writer OAuth and an exact enrolled owner/device key")
	}
	h := &ownerTerminal{s: s, b: b, resource: privateOwnerResource{Enabled: true, OwnerID: pin.OwnerID, Route: pin.Route, Purpose: deviceidentity.HostShell, AllowInput: true}}
	s.hostTerminal = pin
	return h.register(mux, "/account/host-terminal")
}

func (pin HostTerminalConfig) visible(userID string, d accountDeviceView) bool {
	return pin.Enabled && pin.OwnerID == userID && pin.Route == d.Route && d.ProofBound && d.Online && !d.Disabled &&
		slices.Contains(d.Capabilities.Features, protocol.HostShellMethod)
}

var hostConfirmation = template.Must(template.New("host-confirmation").Parse(`<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>主机终端 · CWC</title><link rel="stylesheet" href="/account/host-terminal/app.css"></head>
<body><main><a href="/account">← 我的设备</a><h2>主机终端 · Host terminal</h2>
<p>账号 <code>{{.Owner}}</code><br>设备 <code>{{.Route}}</code></p>
<p>这是本机用户自己的交互 Shell，起始于本人主目录。不是 /work 隔离终端。可读写该用户的文件、运行程序、访问网络，修改会保留。</p>
<p>仅在信任此站点及其管理员时继续。Relay 可见输入和输出；请勿在终端输入密码或密钥。每次最多 5 分钟，可在本机随时停止。Shell 可能照常保存历史；停止会关闭受管终端，不撤销修改或停止另起的外部服务。</p>
<form id="request" data-csrf="{{.CSRF}}">
<input type="hidden" name="purpose" value="host-shell-v1"><input type="hidden" name="route" value="{{.Route}}">
<input type="hidden" name="input" value="yes"><input type="hidden" name="confirm" value="yes">
<button>申请主机终端</button></form>
<button type="button" id="cancel" hidden>取消申请</button>
<p id="status" role="status">申请后，在这台设备的 CWC 窗口点「仅本次允许」。申请页 75 秒内有效。</p></main>
<script nonce="{{.Nonce}}">
const request=document.getElementById("request"),statusLine=document.getElementById("status");
const cancelButton=document.getElementById("cancel"),controller=new AbortController();
const headers={"X-CWC-Owner-CSRF":request.dataset.csrf};
let pending=false;
function cancelIntent(){
 if(!pending)return;
 pending=false;
 cancelButton.hidden=true;
 statusLine.textContent="已取消申请。请刷新后重试。";
 const timer=setTimeout(()=>controller.abort(),1500);
 void fetch("/account/host-terminal/stop",{method:"POST",credentials:"same-origin",redirect:"error",cache:"no-store",headers,body:new URLSearchParams(),keepalive:true})
  .catch(()=>{}).finally(()=>{clearTimeout(timer);controller.abort();});
}
cancelButton.onclick=cancelIntent;
window.addEventListener("pagehide",cancelIntent);
request.onsubmit=async event=>{
 event.preventDefault();
 const body=new URLSearchParams(new FormData(request));
 pending=true;
 cancelButton.hidden=false;
 request.querySelector("button").disabled=true;
 statusLine.textContent="等待设备确认。请在本机 CWC 窗口点「仅本次允许」。";
 try {
  const result=await fetch("/account/host-terminal/approve",{method:"POST",credentials:"same-origin",redirect:"error",cache:"no-store",headers,body,signal:AbortSignal.any([controller.signal,AbortSignal.timeout(80000)])});
  if(!pending)return;
  if(result.status===403&&result.headers.get("X-CWC-Login")==="/account"){
   pending=false;
   cancelButton.hidden=true;
   location.replace("/account");
   return;
  }
  if(result.status!==204) throw Error();
  pending=false;
  cancelButton.hidden=true;
  location.replace("/account/host-terminal/session");
 } catch { if(pending){cancelIntent();statusLine.textContent="验证失败、已拒绝或已超时。请刷新后重试。";} }
};
</script></body></html>`))
