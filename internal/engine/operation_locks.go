package engine

import (
	"encoding/json"
	"errors"
	"runtime"
	"strings"
	"sync"
)

// Hold only the affected resource during mutating RPCs. Reject conflicting
// input immediately: delayed clicks on a changed window can be unsafe.
type operationLocks struct {
	mu     sync.Mutex
	active map[string]bool
}

func (e *Engine) claimMutation(method string, raw json.RawMessage) (func(), error) {
	var keys []string
	files := false
	switch method {
	case "computer_ui_focus", "computer_ui_action", "computer_ui_invoke", "computer_ui_set_text", "computer_touch", "computer_launch", "computer_actions", "computer_move", "computer_click", "computer_scroll", "computer_clipboard_set", "computer_type", "computer_key":
		keys = []string{"gui"}
	case "task_send", "task_stop":
		var in struct {
			TaskID string `json:"task_id"`
		}
		if json.Unmarshal(raw, &in) != nil || !validTaskID(in.TaskID) {
			return nil, errors.New("invalid task identifier")
		}
		keys = []string{"task:" + in.TaskID}
	case "fs_move", "fs_delete", "fs_mkdir", "fs_write", "fs_patch":
		if !e.cfg.AllowFileWrite {
			return nil, nil
		} // let policy return its normal error
		files = true
		var in struct{ Path, Source, Destination string }
		if json.Unmarshal(raw, &in) != nil {
			return nil, errors.New("invalid file write request")
		}
		names := []string{in.Path}
		if method == "fs_move" {
			names = []string{in.Source, in.Destination}
		}
		for _, name := range names {
			path, err := e.ResolvePath(strings.TrimSpace(name))
			if err != nil {
				return nil, err
			}
			if runtime.GOOS == "windows" {
				path = strings.ToLower(path)
			}
			keys = append(keys, "file:"+path)
		}
	case "checkpoint_write":
		keys = []string{"checkpoint"}
	default:
		return nil, nil
	}
	gate := &e.operations
	gate.mu.Lock()
	defer gate.mu.Unlock()
	if gate.active == nil {
		gate.active = make(map[string]bool)
	}
	for _, key := range keys {
		if gate.active[key] {
			return nil, errors.New("conflicting device operation in progress; recheck current state before retrying")
		}
		if files {
			for held := range gate.active {
				other, ok := strings.CutPrefix(held, "file:")
				if ok && (pathWithin(other, key[5:]) || pathWithin(key[5:], other)) {
					return nil, errors.New("another operation is changing this file or directory; reread before retrying")
				}
			}
		}
	}
	for _, key := range keys {
		gate.active[key] = true
	}
	return func() {
		gate.mu.Lock()
		defer gate.mu.Unlock()
		for _, key := range keys {
			delete(gate.active, key)
		}
	}, nil
}
