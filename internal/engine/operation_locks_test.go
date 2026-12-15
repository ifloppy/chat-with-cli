package engine

import (
	"context"
	"encoding/json"
	"testing"
)

func TestSameDeviceMutationIsolation(t *testing.T) {
	e, err := New(Config{Roots: []string{t.TempDir()}, StateDir: t.TempDir(), AllowFileWrite: true})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	done, err := e.claimMutation("computer_actions", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.claimMutation("computer_click", nil); err == nil {
		t.Fatal("interleaved an input batch")
	}
	if _, err = e.Invoke(context.Background(), "system_info", nil); err != nil {
		t.Fatal(err)
	}
	done()
	done, err = e.claimMutation("fs_move", json.RawMessage(`{"source":"source","destination":"target"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"./source", "target", "target/child"} {
		body, _ := json.Marshal(FileWriteInput{Path: name, Content: "must not overwrite"})
		if _, err = e.Invoke(context.Background(), "fs_write", body); err == nil {
			t.Fatalf("concurrent write allowed: %s", name)
		}
	}
	if _, err = e.Invoke(context.Background(), "fs_write", json.RawMessage(`{"path":"other","content":"independent"}`)); err != nil {
		t.Fatal(err)
	}
	done()
	if _, err = e.Invoke(context.Background(), "fs_write", json.RawMessage(`{"path":"target","content":"freed"}`)); err != nil {
		t.Fatal(err)
	}
}
