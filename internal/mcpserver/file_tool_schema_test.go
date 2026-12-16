package mcpserver

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ifloppy/chat-with-cli/internal/engine"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestFileToolSchemaAndLegacyClamping(t *testing.T) {
	ctx := t.Context()
	e, err := engine.New(engine.Config{Roots: []string{t.TempDir()}, StateDir: t.TempDir(), AllowFileWrite: true})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	server := New(LocalCaller{e})
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	srv, err := server.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	client, err := mcp.NewClient(&mcp.Implementation{Name: "fixture", Version: "1"}, nil).Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	list, err := client.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, tool := range list.Tools {
		if tool.Name != "fs_read" && tool.Name != "fs_write" {
			continue
		}
		found++
		raw, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatal(err)
		}
		s := string(raw)
		for _, want := range []string{`"x-cwc-maxMCPHTTPRequestBodyBytes":8388608`, `"x-cwc-maxToolArgumentsJSONBytes":8388608`} {
			if !strings.Contains(s, want) {
				t.Fatalf("%s missing %s: %s", tool.Name, want, s)
			}
		}
		if tool.Name == "fs_read" {
			for _, want := range []string{`"default":65536`, `"minimum":0`, `"x-cwc-defaultAgentMaximumBytes":262144`, `"x-cwc-effectiveMinimumBytes":1`} {
				if !strings.Contains(s, want) {
					t.Fatalf("missing %s: %s", want, s)
				}
			}
			if strings.Contains(s, `"maximum":262144`) {
				t.Fatal("read schema must preserve clamping of larger values")
			}
		} else if strings.Contains(s, `"maxLength"`) || !strings.Contains(s, `"x-cwc-encoding":"UTF-8"`) {
			t.Fatalf("write schema confused characters with UTF-8 bytes: %s", s)
		}
	}
	if found != 2 {
		t.Fatal("missing tools")
	}
	write, err := client.CallTool(ctx, &mcp.CallToolParams{Name: "fs_write", Arguments: map[string]any{"path": "fixture.txt", "content": strings.Repeat("x", 280000)}})
	if err != nil || write.IsError {
		t.Fatalf("fixture write: %v %v", write, err)
	}
	for _, sample := range []struct{ limit, want int }{{0, 1 << 16}, {-1, 1 << 16}, {1, 1}, {1 << 18, 1 << 18}, {1 << 19, 1 << 18}} {
		got, err := client.CallTool(ctx, &mcp.CallToolParams{Name: "fs_read", Arguments: map[string]any{"path": "fixture.txt", "limit": sample.limit}})
		if err != nil || got.IsError {
			t.Fatalf("legacy read limit %d failed: %v %v", sample.limit, got, err)
		}
		content := got.StructuredContent.(map[string]any)["content"].(string)
		if len(content) != sample.want {
			t.Fatalf("read(%d)=%d want %d", sample.limit, len(content), sample.want)
		}
	}
	omitted, err := client.CallTool(ctx, &mcp.CallToolParams{Name: "fs_read", Arguments: map[string]any{"path": "fixture.txt"}})
	if err != nil || omitted.IsError || len(omitted.StructuredContent.(map[string]any)["content"].(string)) != 1<<16 {
		t.Fatal("omitted limit changed")
	}
	last, err := client.CallTool(ctx, &mcp.CallToolParams{Name: "fs_read", Arguments: map[string]any{"path": "fixture.txt", "offset": json.Number("9007199254740991")}})
	if err != nil || last.IsError || last.StructuredContent.(map[string]any)["eof"] != true {
		t.Fatalf("maximum portable JSON offset not accepted: %v %v", last, err)
	}
	account, err := json.Marshal(fileToolInputSchema[engine.FileReadInput](&fakeAccountCaller{}, "fs_read"))
	if err != nil || !strings.Contains(string(account), `"device":`) || !strings.Contains(string(account), `"default":65536`) {
		t.Fatalf("account schema lost route or bounds: %s (%v)", account, err)
	}
	invalid, err := client.CallTool(ctx, &mcp.CallToolParams{Name: "fs_read", Arguments: map[string]any{"path": "fixture.txt", "offset": -1}})
	if err != nil || !invalid.IsError {
		t.Fatal("negative offset was not rejected")
	}
}
