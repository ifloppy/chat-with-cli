package engine

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestWindowsPipeTask(t *testing.T) {
	e := testEngine(t, true)
	defer e.Close()
	value, err := e.Invoke(context.Background(), "task_start", json.RawMessage(`{"command":"echo cwc-windows-smoke"}`))
	if err != nil {
		t.Fatal(err)
	}
	task := value.(TaskInfo)
	deadline := time.Now().Add(10 * time.Second)
	var out strings.Builder
	var offset int64
	for time.Now().Before(deadline) {
		r, err := e.tasks.Read(ReadTaskInput{TaskID: task.ID, Offset: offset})
		if err != nil {
			t.Fatal(err)
		}
		out.WriteString(r.Output)
		offset = r.NextOffset
		if r.EOF {
			if r.Task.State != "completed" || !strings.Contains(out.String(), "cwc-windows-smoke") {
				t.Fatalf("task=%#v output=%q", r.Task, out.String())
			}
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatal("Windows pipe task did not complete")
}
