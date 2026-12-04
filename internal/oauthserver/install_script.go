package oauthserver

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const windowsPackageName = "chat-with-cli-windows-amd64.zip"

func (s *Server) handleInstallScript(w http.ResponseWriter, r *http.Request) {
	github := strings.TrimRight(s.cfg.GitHubURL, "/")
	if github == "" {
		github = "https://github.com/ifloppy/chat-with-cli"
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, github+"/raw/refs/heads/main/install.sh", http.StatusTemporaryRedirect)
}

// Only this fixed, explicitly provisioned public artifact is served. Never
// expose the state directory via a generic file server or directory listing.
func (s *Server) openWindowsPackage() (*os.File, os.FileInfo, error) {
	dir := filepath.Join(s.cfg.StateDir, "downloads")
	di, err := os.Lstat(dir)
	if err != nil {
		return nil, nil, err
	}
	if !di.IsDir() {
		return nil, nil, os.ErrNotExist
	}
	path := filepath.Join(dir, windowsPackageName)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, os.ErrNotExist
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	actual, err := f.Stat()
	if err != nil || !actual.Mode().IsRegular() || !os.SameFile(info, actual) {
		f.Close()
		return nil, nil, os.ErrNotExist
	}
	return f, actual, nil
}
func (s *Server) windowsPackageAvailable() bool {
	f, _, err := s.openWindowsPackage()
	if err != nil {
		return false
	}
	f.Close()
	return true
}
func (s *Server) handleWindowsPackage(w http.ResponseWriter, r *http.Request) {
	f, info, err := s.openWindowsPackage()
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+windowsPackageName+`"`)
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, windowsPackageName, info.ModTime(), f)
}
func quoteShell(s string) string      { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }
func quotePowerShell(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
func windowsInstallCommand(relay string) string {
	return `irm ` + quotePowerShell(relay+"/install.ps1") + ` | iex`
}

func (s *Server) handleWindowsInstallScript(w http.ResponseWriter, r *http.Request) {
	if !s.windowsPackageAvailable() {
		http.NotFound(w, r)
		return
	}
	relay := strings.TrimRight(s.base.String(), "/")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	// Fixed trusted Relay URL, never a request-controlled Host header.
	script := `& {
    $ErrorActionPreference = 'Stop'
    $d = Join-Path $env:TEMP ('cwc-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $d | Out-Null
    try {
        $z = Join-Path $d 'cwc.zip'
        Invoke-WebRequest -UseBasicParsing -Uri ` + quotePowerShell(relay+"/downloads/"+windowsPackageName) + ` -OutFile $z
        Expand-Archive -LiteralPath $z -DestinationPath $d
        powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $d 'install-windows.ps1') -Relay ` + quotePowerShell(relay) + ` -Foreground
        if ($LASTEXITCODE -ne 0) { throw "CWC installer failed (exit $LASTEXITCODE). Run this command again to resume." }
    } finally {
        Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue
        $installed = Join-Path $env:LOCALAPPDATA 'Programs\Chat-With-CLI'
        if ((Test-Path -LiteralPath (Join-Path $installed 'chat-with-cli.exe')) -and (($env:Path -split ';') -notcontains $installed)) { $env:Path = "$installed;$env:Path" }
    }
}`
	_, _ = w.Write([]byte(script))
}
