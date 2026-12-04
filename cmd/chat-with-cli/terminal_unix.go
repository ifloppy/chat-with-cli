//go:build !windows

package main

import (
	"io"
	"os"
)

func openLocalTTY() (io.ReadWriteCloser, error) { return os.OpenFile("/dev/tty", os.O_RDWR, 0) }
