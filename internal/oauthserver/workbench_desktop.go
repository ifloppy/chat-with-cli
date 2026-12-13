package oauthserver

import (
	"encoding/json"
	"html/template"
	"net/http"
	"strconv"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/workbenchdesktop"
)

const desktopBase = "/account/workbench/desktop/"

func (p *workbenchPilot) registerDesktop(mux *http.ServeMux) {
	if p.broker == nil || p.available&workbenchDesktop == 0 {
		return
	}
	mux.HandleFunc("POST "+desktopBase+"open", p.desktop)
	mux.HandleFunc("POST "+desktopBase+"frame", p.desktop)
}

// Every frame and input is a fresh authenticated request. Scope and device
// identity are re-derived; the browser can never choose a command or display.
func (p *workbenchPilot) desktop(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	deny := func() { http.Error(w, "Dedicated desktop unavailable", http.StatusForbidden) }
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if r.ParseForm() != nil || r.URL.RawQuery != "" || workbenchBrowserHandle(r) == "" || len(r.PostForm["route"]) != 1 || len(r.PostForm["grant_id"]) != 1 {
		deny()
		return
	}
	route, id := r.PostForm.Get("route"), r.PostForm.Get("grant_id")
	permit, ok := p.access.authorize(r, route, id, workbenchDesktop)
	if !ok {
		deny()
		return
	}
	open := r.URL.Path == desktopBase+"open"
	cmd := workbenchdesktop.Command{Op: "open"}
	if open {
		if !p.access.server.allowRate(r, "workbench-desktop", 12, time.Minute) {
			deny()
			return
		}
	} else {
		// A foreground viewer refreshes at ~1.5 fps and serializes key events.
		// Leave burst room for typing without allowing unbounded frame work.
		if !p.access.server.allowRate(r, "workbench-desktop-event", 20, time.Second) {
			rateLimited(w, 1)
			return
		}
		cmd.Op = r.PostForm.Get("op")
		cmd.ID = r.PostForm.Get("session")
		if cmd.ID == "" || len(cmd.ID) > 64 {
			deny()
			return
		}
		switch cmd.Op {
		case "frame", "close", "kwrite", "kcalc":
		case "key":
			cmd.Key = r.PostForm.Get("key")
		case "click":
			x, ex := strconv.Atoi(r.PostForm.Get("x"))
			y, ey := strconv.Atoi(r.PostForm.Get("y"))
			if ex != nil || ey != nil {
				deny()
				return
			}
			cmd.X, cmd.Y = x, y
		default:
			deny()
			return
		}
	}
	req, _ := json.Marshal(cmd)
	result, err := p.dispatchWorkbench(r.Context(), permit, req)
	if err != nil {
		deny()
		return
	}
	if !open {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(result)
		return
	}
	var frame workbenchdesktop.Frame
	if json.Unmarshal(result, &frame) != nil || frame.ID == "" || frame.JPEG == "" {
		deny()
		return
	}
	nonce := randomToken(24)
	h := w.Header()
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; img-src data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
	h.Set("Content-Type", "text/html; charset=utf-8")
	_ = desktopView.Execute(w, struct {
		Nonce, Route, Grant, CSRF string
		Frame                     workbenchdesktop.Frame
	}{nonce, route, id, r.PostForm.Get("csrf_token"), frame})
}

var desktopView = template.Must(template.New("private-display").Parse(`<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dedicated desktop · CWC</title>
<style nonce="{{.Nonce}}">
:root{color-scheme:dark;font:15px/1.5 system-ui;background:#17151e;color:#f5f2fa}
body{max-width:960px;margin:4vh auto;padding:0 16px}
header,nav{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
header{justify-content:space-between}h1{font-size:21px;margin:0}p{color:#ccc5dc}
button,a{padding:10px 16px;border:0;border-radius:20px;cursor:pointer;background:#363041;color:inherit;font:inherit;text-decoration:none}
button[aria-pressed=true]{background:#cfbbfc;color:#241e33}button:disabled{opacity:.55}
#close{background:#562d3a}img[hidden]{display:none}img{display:block;width:100%;height:auto;margin-top:16px;border-radius:10px;cursor:crosshair}
:focus-visible{outline:2px solid #d6c3ff;outline-offset:3px}
</style>
<header><h1>Dedicated desktop</h1><a href="/account/workbench">Back to workbench</a></header>
<p>Temporary Linux display · no host files or network. Closing discards this session. The Relay can see its traffic.</p>
<nav><button data-app="kwrite" aria-pressed="true">KWrite</button><button data-app="kcalc" aria-pressed="false">KCalc</button><button id="close">End session</button></nav>
<img id="screen" alt="Private Linux display" width="960" tabindex="0">
<p role="status" id="status">Click the display to type. Basic Latin keys and single clicks only.</p>
<script nonce="{{.Nonce}}">
const screenImage=document.getElementById("screen"), statusText=document.getElementById("status");
const base={route:{{.Route}},grant_id:{{.Grant}},csrf_token:{{.CSRF}},session:{{.Frame.ID}}};
const path="/account/workbench/desktop/frame";
const render=data=>{screenImage.src="data:image/jpeg;base64,"+data.JPEG};
render({JPEG:{{.Frame.JPEG}}});
let stopped=false, busy=false, timer;
const pending=[];
function stop(send) {
 if(stopped)return;
 stopped=true;
 clearTimeout(timer);
 pending.length=0;
 screenImage.removeAttribute("src");
 screenImage.hidden=true;
 document.querySelectorAll("button").forEach(button=>button.disabled=true);
 statusText.textContent="Session ended. Return to the workbench to start again.";
 if(send)navigator.sendBeacon(path,new URLSearchParams({...base,op:"close"}));
}
async function poll() {
 if(stopped||busy)return;
 busy=true;
 const command=pending.shift()||{op:"frame"};
 try{
  const res=await fetch(path,{method:"POST",body:new URLSearchParams({...base,...command}),cache:"no-store",redirect:"error"});
  if(!res.ok)throw Error();
  const data=await res.json();
  if(data.ID!==base.session||!data.JPEG)throw Error();
  if(stopped)return;
  render(data);
  if(["kwrite","kcalc"].includes(command.op)){
   document.querySelectorAll("[data-app]").forEach(b=>b.setAttribute("aria-pressed",String(b.dataset.app===command.op)));
  }
 }catch(_){stop(false)}
 finally{busy=false;if(!stopped)timer=setTimeout(poll,pending.length?20:650)}
}
function send(command){
 if(stopped||pending.length>=32)return;
 pending.push(command);clearTimeout(timer);poll();
}
document.querySelectorAll("[data-app]").forEach(b=>b.onclick=()=>{screenImage.focus();send({op:b.dataset.app})});
screenImage.onclick=e=>{
 const b=screenImage.getBoundingClientRect();
 if(!b.width||!b.height)return;
 screenImage.focus();
 send({op:"click",x:Math.floor((e.clientX-b.left)*960/b.width),y:Math.floor((e.clientY-b.top)*620/b.height)});
};
screenImage.onkeydown=e=>{
 if(e.ctrlKey||e.altKey||e.metaKey)return;
 const key={Enter:"Return",Backspace:"BackSpace",ArrowLeft:"Left",ArrowRight:"Right",ArrowUp:"Up",ArrowDown:"Down",Home:"Home",End:"End",Delete:"Delete",Escape:"Escape"}[e.key]||e.key;
 if(!/^[ -~]$|^(Return|BackSpace|Delete|Escape|Up|Down|Left|Right|Home|End)$/.test(key))return;
 e.preventDefault();send({op:"key",key});
};
document.getElementById("close").onclick=()=>stop(true);
window.addEventListener("pagehide",()=>stop(true));
timer=setTimeout(poll,650);
</script></html>`))
