package engine

import (
	"context"
	"encoding/json"
	"github.com/ifloppy/chat-with-cli/internal/mcpgateway"
	"path/filepath"
	"testing"
)

func TestRemoteMCPManagementRequiresUnrestrictedExec(t *testing.T) {
	for _, allow := range []bool{false, true} {
		t.Run(map[bool]string{true: "allowed", false: "denied"}[allow], func(t *testing.T) {
			e := testEngine(t, allow)
			defer e.Close()
			path := filepath.Join(t.TempDir(), "mcp.json")
			e.SetMCPGateway(mcpgateway.New(path))
			raw := json.RawMessage(`{"server":"example","action":"add","config":{"transport":"stdio","command":"example","enabled":true,"expose":true}}`)
			_, err := e.Invoke(context.Background(), "mcp_server_manage", raw)
			if (err == nil) != allow {
				t.Fatalf("allow=%v error=%v", allow, err)
			}
			r, err := mcpgateway.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			if (len(r.Servers) == 1) != allow {
				t.Fatalf("allow=%v registry=%#v", allow, r)
			}
		})
	}
}
