package engine

import (
	"io"
	"syscall"
)

// taskTerminal keeps OS process and console mechanics out of the task manager.
type taskTerminal interface {
	io.ReadWriteCloser
	Stop(syscall.Signal) error
	Finish()
}
