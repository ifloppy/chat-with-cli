package engine

import (
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The initial Windows backend uses ordinary pipes, not a Unix PTY or ConPTY.
// A job object owns the child process tree. Windows signals are translated to
// termination; callers must not assume Unix interactive signal semantics.
type windowsTaskTerminal struct {
	input, output *os.File
	mu            sync.Mutex
	job           windows.Handle
}

func processExists(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	state, err := windows.WaitForSingleObject(h, 0)
	return err == nil && state == uint32(windows.WAIT_TIMEOUT)
}
func startTaskTerminal(cmd *exec.Cmd) (taskTerminal, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = windows.CloseHandle(job)
		}
	}()
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		return nil, err
	}
	childIn, input, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer childIn.Close()
	output, childOut, err := os.Pipe()
	if err != nil {
		input.Close()
		return nil, err
	}
	defer childOut.Close()
	defer func() {
		if !ok {
			input.Close()
			output.Close()
		}
	}()
	cmd.Stdin = childIn
	cmd.Stdout = childOut
	cmd.Stderr = childOut
	// Start suspended, then assign the job before any user code can spawn
	// descendants. Resume the single initial thread only after assignment.
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_SUSPENDED
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err == nil {
		err = windows.AssignProcessToJobObject(job, h)
		windows.CloseHandle(h)
	}
	if err == nil {
		err = resumeInitialThread(uint32(cmd.Process.Pid))
	}
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, fmt.Errorf("initialize Windows job process: %w", err)
	}
	ok = true
	return &windowsTaskTerminal{input: input, output: output, job: job}, nil
}
func resumeInitialThread(pid uint32) error {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ThreadEntry32{Size: uint32(unsafe.Sizeof(windows.ThreadEntry32{}))}
	for err = windows.Thread32First(snapshot, &entry); err == nil; err = windows.Thread32Next(snapshot, &entry) {
		if entry.OwnerProcessID != pid {
			continue
		}
		thread, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, entry.ThreadID)
		if err != nil {
			return err
		}
		defer windows.CloseHandle(thread)
		previous, err := windows.ResumeThread(thread)
		if err != nil {
			return err
		}
		if previous != 1 {
			return fmt.Errorf("unexpected initial thread suspend count %d", previous)
		}
		return nil
	}
	return fmt.Errorf("initial thread not found: %w", err)
}

func (t *windowsTaskTerminal) Read(p []byte) (int, error)  { return t.output.Read(p) }
func (t *windowsTaskTerminal) Write(p []byte) (int, error) { return t.input.Write(p) }
func (t *windowsTaskTerminal) Stop(sig syscall.Signal) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.job == 0 {
		return os.ErrProcessDone
	}
	return windows.TerminateJobObject(t.job, 1)
}
func (t *windowsTaskTerminal) Finish() {
	_ = t.input.Close()
	t.mu.Lock()
	if t.job != 0 {
		_ = windows.CloseHandle(t.job)
		t.job = 0
	}
	t.mu.Unlock()
	// Bound drain time even if an escaped process inherited an output handle.
	time.AfterFunc(2*time.Second, func() { _ = t.output.Close() })
}
func (t *windowsTaskTerminal) Close() error {
	t.Finish()
	return t.output.Close()
}
