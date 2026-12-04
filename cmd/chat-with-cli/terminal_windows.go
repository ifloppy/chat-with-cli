package main

import (
	"io"
	"os"
)

type consoleTTY struct{ input, output *os.File }

func (t *consoleTTY) Read(p []byte) (int, error)  { return t.input.Read(p) }
func (t *consoleTTY) Write(p []byte) (int, error) { return t.output.Write(p) }
func (t *consoleTTY) Close() error {
	err := t.input.Close()
	e := t.output.Close()
	if err != nil {
		return err
	}
	return e
}
func openLocalTTY() (io.ReadWriteCloser, error) {
	in, err := os.OpenFile("CONIN$", os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	out, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0)
	if err != nil {
		in.Close()
		return nil, err
	}
	return &consoleTTY{input: in, output: out}, nil
}
