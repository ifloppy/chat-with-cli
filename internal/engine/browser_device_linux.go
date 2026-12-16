//go:build linux

package engine

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"golang.org/x/sys/unix"
)

func (e *Engine) BrowserResourcesAvailable() bool { return true }
func (e *Engine) BrowserFilesAvailable() bool     { return e.cfg.AllowBrowserFiles && len(e.roots) > 0 }

// Only kernel counters, read directly; no shell, process list or environment.
func procCPU(r io.Reader) (total, idle uint64, ok bool) {
	scanner := bufio.NewScanner(io.LimitReader(r, 4096))
	if !scanner.Scan() {
		return 0, 0, false
	}
	fields := strings.Fields(scanner.Text())
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, 0, false
	}
	// guest/guest_nice are already included in user/nice.
	for i, field := range fields[1:min(len(fields), 9)] {
		v, err := strconv.ParseUint(field, 10, 64)
		if err != nil || ^uint64(0)-total < v {
			return 0, 0, false
		}
		total += v
		if i == 3 || i == 4 {
			idle += v
		}
	}
	return total, idle, total > 0
}

func procMemory(r io.Reader) (total, available uint64) {
	scanner := bufio.NewScanner(io.LimitReader(r, 65536))
	haveAvailable := false
	for scanner.Scan() {
		f := strings.Fields(scanner.Text())
		if len(f) != 3 || f[2] != "kB" || (f[0] != "MemTotal:" && f[0] != "MemAvailable:") {
			continue
		}
		x, err := strconv.ParseUint(f[1], 10, 54)
		if err != nil {
			continue
		}
		if f[0] == "MemTotal:" {
			total = x * 1024
		} else {
			available = x * 1024
			haveAvailable = true
		}
	}
	if !haveAvailable || available > total {
		return 0, 0
	}
	return
}

func readProcCPU() (uint64, uint64, bool) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	defer f.Close()
	return procCPU(f)
}

func (e *Engine) browserResources(ctx context.Context) (protocol.BrowserResourceSnapshot, error) {
	out := protocol.BrowserResourceSnapshot{}
	if f, err := os.Open("/proc/meminfo"); err == nil {
		out.MemoryTotal, out.MemoryAvailable = procMemory(f)
		_ = f.Close()
	}
	first, idle, ok := readProcCPU()
	if ok {
		timer := time.NewTimer(250 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return protocol.BrowserResourceSnapshot{}, ctx.Err()
		case <-timer.C:
		}
		second, nextIdle, ok := readProcCPU()
		if ok && second > first && nextIdle >= idle && nextIdle-idle <= second-first {
			pct := 100 * (1 - float64(nextIdle-idle)/float64(second-first))
			out.CPUPercent = &pct
		}
	}
	return out, e.checkContext(ctx)
}

func browserVisibleComponent(name string) bool {
	return name != "" && len(name) <= 255 && utf8.ValidString(name) &&
		!strings.HasPrefix(name, ".") && !strings.ContainsAny(name, "/\\:") &&
		strings.IndexFunc(name, unicode.IsControl) < 0
}

func (e *Engine) browserFiles(ctx context.Context, in protocol.BrowserFilesQuery) (protocol.BrowserFilesSnapshot, error) {
	out := protocol.BrowserFilesSnapshot{}
	denied := errors.New("directory is not available for browser browsing")
	if !e.BrowserFilesAvailable() || in.Root < 0 || in.Root > min(len(e.roots), protocol.BrowserRootsLimit) || len(in.Path) > protocol.BrowserPathLimit {
		return out, denied
	}
	for _, root := range e.roots[:min(len(e.roots), protocol.BrowserRootsLimit)] {
		if e.isProtectedPath(root) {
			out.Roots = append(out.Roots, "")
			continue
		}
		out.Roots = append(out.Roots, root)
	}
	if in.Root == 0 {
		if in.Path != "" {
			return protocol.BrowserFilesSnapshot{}, denied
		}
		return out, e.checkContext(ctx)
	}
	root := out.Roots[in.Root-1]
	if root == "" {
		return protocol.BrowserFilesSnapshot{}, denied
	}
	rel := "."
	if in.Path != "" {
		for _, part := range strings.Split(in.Path, "/") {
			if !browserVisibleComponent(part) || shouldSkipDir(part) {
				return protocol.BrowserFilesSnapshot{}, denied
			}
		}
		rel = filepath.FromSlash(in.Path)
	}
	rootFD, err := openRootFD(root)
	if err != nil {
		return protocol.BrowserFilesSnapshot{}, denied
	}
	defer unix.Close(rootFD)
	fd, err := secureOpenBeneath(rootFD, rel, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NONBLOCK)
	if err != nil {
		return protocol.BrowserFilesSnapshot{}, denied
	}
	file := os.NewFile(uintptr(fd), "browser directory")
	defer file.Close()
	dir, err := fdCanonicalPath(fd)
	if err != nil || !pathWithin(root, dir) || e.isProtectedPath(dir) || dir != filepath.Join(root, rel) {
		return protocol.BrowserFilesSnapshot{}, denied
	}
	entries, err := file.ReadDir(protocol.BrowserDirectoryLimit + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return protocol.BrowserFilesSnapshot{}, denied
	}
	if len(entries) > protocol.BrowserDirectoryLimit {
		entries = entries[:protocol.BrowserDirectoryLimit]
		out.Truncated = true
	}
	for _, entry := range entries {
		if err := e.checkContext(ctx); err != nil {
			return protocol.BrowserFilesSnapshot{}, err
		}
		if !browserVisibleComponent(entry.Name()) || (entry.IsDir() && shouldSkipDir(entry.Name())) ||
			entry.Type()&os.ModeSymlink != 0 || (!entry.IsDir() && !entry.Type().IsRegular()) ||
			e.isProtectedPath(filepath.Join(dir, entry.Name())) {
			continue
		}
		out.Entries = append(out.Entries, protocol.BrowserFileEntry{Name: entry.Name(), Directory: entry.IsDir()})
	}
	sort.Slice(out.Entries, func(i, j int) bool {
		a, b := out.Entries[i], out.Entries[j]
		if a.Directory != b.Directory {
			return a.Directory
		}
		return a.Name < b.Name
	})
	// The open directory may have been renamed while it was read.
	after, err := fdCanonicalPath(fd)
	if err != nil || after != dir || e.isProtectedPath(after) {
		return protocol.BrowserFilesSnapshot{}, denied
	}
	return out, e.checkContext(ctx)
}
