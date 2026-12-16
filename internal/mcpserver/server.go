package mcpserver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/ifloppy/chat-with-cli/internal/engine"
	"github.com/ifloppy/chat-with-cli/internal/mcpgateway"
	"github.com/ifloppy/chat-with-cli/internal/version"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var Version = version.Value

type Caller interface {
	Call(context.Context, string, json.RawMessage) (json.RawMessage, error)
}

// AccountDevice is a device visible through the account-level MCP endpoint.
// Selector is the stable account-local value clients can pass as device.
type AccountDevice struct {
	Selector         string   `json:"selector"`
	Alias            string   `json:"alias,omitempty"`
	ID               string   `json:"id,omitempty"`
	Name             string   `json:"name"`
	Online           bool     `json:"online"`
	Enabled          bool     `json:"enabled"`
	Gateway          bool     `json:"mcp_gateway,omitempty"`
	Shared           bool     `json:"shared,omitempty"`
	Owner            string   `json:"owner,omitempty"`
	Permissions      []string `json:"permissions,omitempty"`
	ExclusiveControl bool     `json:"exclusive_control,omitempty"`
	Controller       string   `json:"controller,omitempty"`
	ControlExpires   string   `json:"control_expires,omitempty"`
	ControlBusy      bool     `json:"control_busy,omitempty"`
}

type AccountDeviceListOutput struct {
	Devices []AccountDevice `json:"devices"`
}

// AccountCaller is used only by the account-level /mcp resource. Each actual
// device call resolves an explicit selector or the only accessible enabled
// device, revalidating current ownership without shared session state.
type AccountCaller interface {
	Caller
	Devices(context.Context) ([]AccountDevice, error)
	CallDevice(context.Context, string, string, json.RawMessage) (json.RawMessage, error)
}

func accountInputSchema[In any](caller Caller) any {
	if _, ok := caller.(AccountCaller); !ok {
		return nil
	}
	schema, err := jsonschema.For[In](nil)
	if err != nil {
		panic(fmt.Errorf("build account tool input schema: %w", err))
	}
	if schema.Properties == nil {
		schema.Properties = map[string]*jsonschema.Schema{}
	}
	schema.Properties["device"] = &jsonschema.Schema{
		Type:        "string",
		Description: "Account device selector (d/1, alias/name, full ID, or unique device name). Omit only when exactly one enabled accessible device exists.",
	}
	order := []string{"device"}
	for _, name := range schema.PropertyOrder {
		if name != "device" {
			order = append(order, name)
		}
	}
	schema.PropertyOrder = order
	return schema
}

func callTool(ctx context.Context, req *mcp.CallToolRequest, caller Caller, method string, raw json.RawMessage) (json.RawMessage, error) {
	account, ok := caller.(AccountCaller)
	if !ok {
		return caller.Call(ctx, method, raw)
	}
	if req == nil || req.Params == nil {
		return nil, fmt.Errorf("account MCP call is missing arguments")
	}
	args, err := json.Marshal(req.Params.Arguments)
	if err != nil {
		return nil, fmt.Errorf("encode account MCP arguments: %w", err)
	}
	var routing struct {
		Device string `json:"device"`
	}
	if err := json.Unmarshal(args, &routing); err != nil {
		return nil, fmt.Errorf("invalid account device selector")
	}
	return account.CallDevice(ctx, routing.Device, method, raw)
}

func addAccountDevicesTool(server *mcp.Server, caller AccountCaller) {
	handler := func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, AccountDeviceListOutput, error) {
		devices, err := caller.Devices(ctx)
		if err != nil {
			return nil, AccountDeviceListOutput{}, err
		}
		return nil, AccountDeviceListOutput{Devices: devices}, nil
	}
	mcp.AddTool(server, &mcp.Tool{
		Name:        "devices_list",
		Title:       "List account devices",
		Description: "List devices owned by or explicitly shared with this authenticated account, and return stable short selectors and configured aliases. Device may be omitted only if exactly one enabled accessible device exists.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, DestructiveHint: boolPtr(false), IdempotentHint: true, OpenWorldHint: boolPtr(false)},
	}, handler)
}

// ToolDescriptor is the security-relevant portion of an MCP tool descriptor.
// It is shared with the Agent CLI audit display so that the displayed list
// cannot drift from the names and annotations exposed by this package.
type ToolDescriptor struct {
	Name        string
	Title       string
	ReadOnly    bool
	Destructive bool
	OpenWorld   bool
}

// ToolCatalog returns the tools exposed by New in deterministic order. The
// catalog intentionally omits schemas and descriptions because it is also
// used in local audit output, where request data and large descriptors are not
// useful.
func ToolCatalog() []ToolDescriptor {
	names := make([]string, 0, len(toolTitles))
	for name := range toolTitles {
		names = append(names, name)
	}
	sort.Strings(names)

	catalog := make([]ToolDescriptor, 0, len(names))
	for _, name := range names {
		annotations := toolAnnotations(name)
		descriptor := ToolDescriptor{
			Name:     name,
			Title:    toolTitle(name),
			ReadOnly: annotations != nil && annotations.ReadOnlyHint,
		}
		if annotations != nil && annotations.DestructiveHint != nil {
			descriptor.Destructive = *annotations.DestructiveHint
		}
		if annotations != nil && annotations.OpenWorldHint != nil {
			descriptor.OpenWorld = *annotations.OpenWorldHint
		}
		catalog = append(catalog, descriptor)
	}
	return catalog
}

type LocalCaller struct{ Engine *engine.Engine }

// Clipboard writes require Relay owner authorization, not local stdio.
func (c LocalCaller) AndroidClipboardAvailable() bool { return false }

func (c LocalCaller) GatewayAvailable() bool { return c.Engine != nil && c.Engine.GatewayAvailable() }
func (c LocalCaller) MCPManagementAvailable() bool {
	return c.Engine != nil && c.Engine.MCPManagementAvailable()
}

func (c LocalCaller) Call(ctx context.Context, method string, raw json.RawMessage) (json.RawMessage, error) {
	value, err := c.Engine.Invoke(ctx, method, raw)
	if err != nil {
		return nil, err
	}
	return json.Marshal(value)
}

func addTool[In, Out any](server *mcp.Server, caller Caller, name, description string) {
	handler := func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, Out, error) {
		var out Out
		raw, err := json.Marshal(in)
		if err != nil {
			return nil, out, err
		}
		result, err := callTool(ctx, req, caller, name, raw)
		if err != nil {
			return nil, out, err
		}
		if err := json.Unmarshal(result, &out); err != nil {
			return nil, out, fmt.Errorf("decode %s result: %w", name, err)
		}
		return nil, out, nil
	}
	tool := &mcp.Tool{Name: name, Title: toolTitle(name), Description: description, InputSchema: fileToolInputSchema[In](caller, name), Annotations: toolAnnotations(name)}
	mcp.AddTool(server, tool, handler)
}

func boolPtr(value bool) *bool { return &value }

// If an Agent predates optional feature negotiation, keep all original
// tools available but do not advertise tools its Engine cannot execute.
// Callers that do not expose feature state (e.g. static unit test fixtures)
// retain the historical full tool catalog.
func gatewayAvailable(c Caller) bool {
	if cap, ok := c.(interface{ GatewayAvailable() bool }); ok {
		return cap.GatewayAvailable()
	}
	return true
}

func mcpManagementAvailable(c Caller) bool {
	if cap, ok := c.(interface{ MCPManagementAvailable() bool }); ok {
		return cap.MCPManagementAvailable()
	}
	return gatewayAvailable(c)
}

var toolTitles = map[string]string{
	"audit_recent":           "Read recent audit events",
	"checkpoint_read":        "Read workspace checkpoint",
	"checkpoint_write":       "Write workspace checkpoint",
	"computer_touch":         "Tap, long press, or swipe on Android",
	"computer_launch":        "Launch an Android package",
	"computer_actions":       "Run Android input steps",
	"fs_read_image":          "Read an image file",
	"computer_click":         "Click pointer",
	"computer_info":          "Inspect computer capabilities",
	"computer_key":           "Send keyboard shortcut",
	"computer_move":          "Move pointer",
	"computer_observe":       "Observe computer",
	"computer_screenshot":    "Capture screenshot",
	"computer_scroll":        "Scroll desktop",
	"computer_clipboard_set": "Write Android clipboard once",
	"computer_type":          "Type text",
	"computer_ui_action":     "Invoke UI action",
	"computer_ui_find":       "Find UI elements",
	"computer_ui_focus":      "Focus UI element",
	"computer_ui_get_text":   "Read UI text",
	"computer_ui_invoke":     "Invoke UI element",
	"computer_ui_set_text":   "Set UI text",
	"computer_ui_tree":       "Inspect UI tree",
	"computer_ui_wait":       "Wait for UI element",
	"fs_list":                "List files",
	"fs_delete":              "Delete file",
	"fs_mkdir":               "Create directory",
	"fs_move":                "Move file",
	"fs_patch":               "Patch file",
	"fs_read":                "Read file",
	"fs_search":              "Search files",
	"mcp_servers_list":       "List downstream MCP servers",
	"mcp_tools_search":       "Discover downstream MCP tools",
	"mcp_tool_inspect":       "Inspect downstream MCP schema",
	"mcp_tool_call":          "Call downstream MCP tool",
	"mcp_server_manage":      "Manage downstream MCP server",
	"fs_write":               "Write file",
	"system_info":            "Inspect system",
	"task_list":              "List tasks",
	"task_read":              "Read task output",
	"task_send":              "Send task input",
	"task_start":             "Start task",
	"task_stop":              "Stop task",
	"task_wait":              "Wait for task output",
}

func toolTitle(name string) string { return toolTitles[name] }

func toolAnnotations(name string) *mcp.ToolAnnotations {
	switch name {
	case "system_info", "computer_info", "computer_screenshot", "computer_observe", "computer_ui_tree", "computer_ui_find", "computer_ui_wait", "computer_ui_get_text", "task_read", "task_wait", "task_list", "audit_recent", "fs_read_image", "fs_read", "fs_list", "fs_search", "checkpoint_read", "mcp_servers_list", "mcp_tools_search", "mcp_tool_inspect":
		return &mcp.ToolAnnotations{ReadOnlyHint: true, DestructiveHint: boolPtr(false), IdempotentHint: true, OpenWorldHint: boolPtr(false)}
	case "fs_write", "fs_patch", "fs_delete", "fs_move", "checkpoint_write":
		return &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPtr(true), OpenWorldHint: boolPtr(false)}
	case "fs_mkdir":
		return &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPtr(false), IdempotentHint: true, OpenWorldHint: boolPtr(false)}
	case "computer_ui_focus", "computer_ui_action", "computer_ui_invoke", "computer_ui_set_text", "computer_move", "computer_click", "computer_scroll", "computer_type", "computer_key", "task_start", "task_send", "task_stop":
		return &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPtr(true), OpenWorldHint: boolPtr(true)}
	default:
		return &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPtr(true), OpenWorldHint: boolPtr(true)}
	}
}

// Use an explicit compatibility envelope only when the client requests it.
// Keep the default MCP ImageContent path and Agent RPC unchanged.
const maxBridgeImageBytes = 512 << 10

func validateImageDelivery(mode string) error {
	switch mode {
	case "", "native", "bridge":
		return nil
	default:
		return fmt.Errorf("image_delivery must be native or bridge")
	}
}

func imageDeliveryResult(shot engine.ComputerScreenshotOutput, mode string) (engine.ComputerScreenshotMetaOutput, []mcp.Content, error) {
	meta := engine.ComputerScreenshotMetaOutput{MIMEType: shot.MIMEType, Width: shot.Width, Height: shot.Height, Frame: shot.Frame}
	if mode != "bridge" {
		return meta, []mcp.Content{&mcp.ImageContent{MIMEType: shot.MIMEType, Data: shot.Data}}, nil
	}
	if len(shot.Data) == 0 || len(shot.Data) > maxBridgeImageBytes {
		return meta, nil, fmt.Errorf("bridge image must be 1 to %d bytes; use JPEG, lower quality or Android resize/crop, or use native delivery", maxBridgeImageBytes)
	}
	if shot.MIMEType != "image/png" && shot.MIMEType != "image/jpeg" {
		return meta, nil, fmt.Errorf("bridge image must be PNG or JPEG")
	}
	meta.Image = &engine.BridgeImage{Type: "image", MIMEType: shot.MIMEType, Data: base64.StdEncoding.EncodeToString(shot.Data)}
	// A short explicit text block prevents the SDK from serializing the
	// entire structured result as a fallback text block.
	return meta, []mcp.Content{&mcp.TextContent{Text: "Image is in structuredContent.image. Decode programmatically; do not treat its base64 data as prose."}}, nil
}

func addImageTool[In any](server *mcp.Server, caller Caller, name, description string) {
	handler := func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, engine.ComputerScreenshotMetaOutput, error) {
		var shot engine.ComputerScreenshotOutput
		var mode string
		switch typed := any(&in).(type) {
		case *engine.ComputerScreenshotInput:
			mode, typed.ImageDelivery = typed.ImageDelivery, ""
		case *engine.FileReadImageInput:
			mode, typed.ImageDelivery = typed.ImageDelivery, ""
		}
		if err := validateImageDelivery(mode); err != nil {
			return nil, engine.ComputerScreenshotMetaOutput{}, err
		}
		raw, err := json.Marshal(in)
		if err != nil {
			return nil, engine.ComputerScreenshotMetaOutput{}, err
		}
		result, err := callTool(ctx, req, caller, name, raw)
		if err != nil {
			return nil, engine.ComputerScreenshotMetaOutput{}, err
		}
		if err := json.Unmarshal(result, &shot); err != nil {
			return nil, engine.ComputerScreenshotMetaOutput{}, err
		}
		meta, content, err := imageDeliveryResult(shot, mode)
		if err != nil {
			return nil, engine.ComputerScreenshotMetaOutput{}, err
		}
		return &mcp.CallToolResult{Content: content}, meta, nil
	}
	tool := &mcp.Tool{Name: name, Title: toolTitle(name), Description: description, InputSchema: fileToolInputSchema[In](caller, name), Annotations: toolAnnotations(name)}
	mcp.AddTool(server, tool, handler)
}

func addObserveTool(server *mcp.Server, caller Caller) {
	handler := func(ctx context.Context, req *mcp.CallToolRequest, in engine.ComputerObserveInput) (*mcp.CallToolResult, engine.ComputerObserveMetaOutput, error) {
		var observed engine.ComputerObserveOutput
		mode := in.ImageDelivery
		in.ImageDelivery = ""
		if err := validateImageDelivery(mode); err != nil {
			return nil, engine.ComputerObserveMetaOutput{}, err
		}
		raw, err := json.Marshal(in)
		if err != nil {
			return nil, engine.ComputerObserveMetaOutput{}, err
		}
		result, err := callTool(ctx, req, caller, "computer_observe", raw)
		if err != nil {
			return nil, engine.ComputerObserveMetaOutput{}, err
		}
		if err := json.Unmarshal(result, &observed); err != nil {
			return nil, engine.ComputerObserveMetaOutput{}, err
		}
		meta := engine.ComputerObserveMetaOutput{Info: observed.Info, UI: observed.UI, ScreenshotReason: observed.ScreenshotReason, Foreground: observed.Foreground, UIError: observed.UIError}
		var content []mcp.Content
		if observed.Screenshot != nil {
			shotMeta, shotContent, err := imageDeliveryResult(*observed.Screenshot, mode)
			if err != nil {
				return nil, engine.ComputerObserveMetaOutput{}, err
			}
			meta.Screenshot = &shotMeta
			content = shotContent
			if mode == "bridge" {
				content = []mcp.Content{&mcp.TextContent{Text: "Image is in structuredContent.screenshot.image. Decode programmatically; do not treat its base64 data as prose."}}
			}
		}
		return &mcp.CallToolResult{Content: content}, meta, nil
	}
	tool := &mcp.Tool{Name: "computer_observe", Title: toolTitle("computer_observe"), Description: "Observe the current GUI in one call using bounded semantic UI data and an optional screenshot. Android auto captures a screenshot and include_ui optionally requests a UI dump. Desktop auto uses semantic UI when sufficient.", InputSchema: accountInputSchema[engine.ComputerObserveInput](caller), Annotations: toolAnnotations("computer_observe")}
	mcp.AddTool(server, tool, handler)
}

func New(caller Caller) *mcp.Server {
	instructions := `For coding work, use fs_search to locate code, fs_read to inspect it and obtain a SHA-256 snapshot, then prefer fs_patch for localized edits. Use fs_write rewrite for new files or intentional full-file replacement, and pass the fresh expected_sha256 for existing files. Use fs_mkdir, fs_move, and fs_delete for lifecycle changes instead of shell workarounds. After edits, use task_start/task_wait for gofmt, formatters, tests, builds, and git diff/status; task_wait returns incremental output through next_offset. If a write reports a snapshot mismatch, reread the file and reconsider the patch. For GUI work, start with computer_observe when state is unknown. On Android, use screenshots first and computer_touch for coordinate input. On desktop, prefer computer_ui_invoke for a unique semantic action, computer_ui_get_text/set_text for text fields, and computer_ui_find/tree for inspection. Use screenshots and pointer tools as desktop fallbacks. Do not restart a task merely because MCP or chat reconnects. Use checkpoint_write at meaningful development milestones so another agent/session can resume the workspace.`
	account, accountMode := caller.(AccountCaller)
	if accountMode {
		instructions = `This is the account-level MCP endpoint. Start with devices_list when the target device is not already unambiguous. Use the stable short selector from devices_list (or alias/name, full ID or unique display name). Omit device only if exactly one enabled accessible device exists. Requests remain stateless; never assume a previous call selected a device. ` + instructions
	}
	server := mcp.NewServer(&mcp.Implementation{
		Name: "chat-with-cli", Version: Version,
	}, &mcp.ServerOptions{Instructions: instructions})
	if accountMode {
		addAccountDevicesTool(server, account)
	}

	addTool[struct{}, engine.SystemInfoOutput](server, caller, "system_info",
		"Show the connected machine, allowed filesystem roots, and whether shell execution is enabled.")
	addTool[struct{}, engine.ComputerInfoOutput](server, caller, "computer_info",
		"Show computer permissions separately from detected screenshot, input and accessibility availability. Check before using platform-specific tools.")
	addImageTool[engine.ComputerScreenshotInput](server, caller, "computer_screenshot",
		"Capture the current screen as MCP image content. Windows uses the virtual desktop; Android can crop or resize and reports coordinate frame metadata.")
	addImageTool[engine.FileReadImageInput](server, caller, "fs_read_image",
		"Read a bounded PNG or JPEG in an allowed filesystem root as MCP image content.")
	addTool[engine.AndroidTouchInput, engine.Ack](server, caller, "computer_touch",
		"Android only. Tap, long press, or swipe in screen, image, or normalized coordinates.")
	addTool[engine.AndroidLaunchInput, engine.Ack](server, caller, "computer_launch",
		"Android only. Start the launcher activity for a package.")
	addTool[engine.AndroidActionsInput, engine.AndroidActionsOutput](server, caller, "computer_actions",
		"Android only. Run up to eight input steps in order, stopping at the first error. Earlier steps can take effect.")
	addObserveTool(server, caller)
	addTool[engine.ComputerUITreeInput, engine.ComputerUIQueryOutput](server, caller, "computer_ui_tree",
		"Inspect a bounded accessibility tree on supported platforms. Windows semantic UI Automation is not yet supported; use screenshot observation. Requires --allow-accessibility.")
	addTool[engine.ComputerUIFindInput, engine.ComputerUIQueryOutput](server, caller, "computer_ui_find",
		"Find accessible UI elements by application, name/description/role text, and optional exact role. Requires --allow-accessibility. Returns opaque refs, bounds, and semantic actions.")
	addTool[engine.ComputerUIWaitInput, engine.ComputerUIQueryOutput](server, caller, "computer_ui_wait",
		"Wait up to 30 seconds for a matching accessible UI element to appear. Requires --allow-accessibility. Prefer this over repeated screenshots while an app is loading.")
	addTool[engine.ComputerUIRefInput, engine.Ack](server, caller, "computer_ui_focus",
		"Focus an accessible UI element by opaque ref. Requires --allow-computer-use.")
	addTool[engine.ComputerUIActionInput, engine.ComputerUIActionOutput](server, caller, "computer_ui_action",
		"Invoke an accessibility-provided semantic action such as click/press/activate by opaque ref. Requires --allow-computer-use.")
	addTool[engine.ComputerUIInvokeInput, engine.ComputerUIInvokeOutput](server, caller, "computer_ui_invoke",
		"Atomically wait for/find one visible enabled accessible element and invoke its semantic action. Refuses ambiguous or incomplete searches instead of guessing. Requires --allow-computer-use.")
	addTool[engine.ComputerUIGetTextInput, engine.ComputerUIGetTextOutput](server, caller, "computer_ui_get_text",
		"Read bounded UTF-8 contents from one uniquely selected visible AT-SPI Text control without screenshots or OCR. Requires --allow-accessibility.")
	addTool[engine.ComputerUISetTextInput, engine.ComputerUISetTextOutput](server, caller, "computer_ui_set_text",
		"Atomically find one visible enabled AT-SPI EditableText control and replace its UTF-8 contents without pointer or keyboard injection. Requires --allow-computer-use.")
	addTool[engine.ComputerMoveInput, engine.Ack](server, caller, "computer_move", "Move the pointer to screen coordinates (Windows: pixels relative to the virtual desktop screenshot top-left).")
	addTool[engine.ComputerClickInput, engine.Ack](server, caller, "computer_click", "Click the current pointer position with left, middle, right, back, or forward button.")
	addTool[engine.ComputerScrollInput, engine.Ack](server, caller, "computer_scroll", "Scroll horizontally and/or vertically at the current pointer position.")
	if cap, ok := caller.(interface{ AndroidClipboardAvailable() bool }); !ok || cap.AndroidClipboardAvailable() {
		addTool[engine.AndroidClipboardInput, engine.Ack](server, caller, "computer_clipboard_set",
			"Request a single Android clipboard replacement with Unicode text. Requires the owner, computer-control permission, and local opt-in to Termux:API or the armed paired CWC Clipboard app. CWC does not read, paste, or submit. An OK response confirms helper completion, not that Android allowed the final clipboard write; verify manually.")
	}
	addTool[engine.ComputerTypeInput, engine.Ack](server, caller, "computer_type", "Type text into the currently focused application.")
	addTool[engine.ComputerKeyInput, engine.Ack](server, caller, "computer_key", "Send a key chord such as ctrl+shift+p or Return to the focused application.")
	addTool[engine.StartTaskInput, engine.TaskInfo](server, caller, "task_start",
		"Start a shell task (PTY on Unix, pipes on Windows). Returns immediately with a task_id; the task continues independently of the MCP request.")
	addTool[engine.ReadTaskInput, engine.ReadTaskOutput](server, caller, "task_read",
		"Read only new task output by byte offset. Reuse next_offset to keep long build/test/agent logs out of context.")
	addTool[engine.WaitTaskInput, engine.ReadTaskOutput](server, caller, "task_wait",
		"Long-poll until a task produces new output, finishes, or the bounded timeout expires. Prefer this over rapid task_read polling.")
	addTool[engine.SendTaskInput, engine.Ack](server, caller, "task_send",
		"Send text or control bytes to an active shell task; Windows uses pipes, not a full terminal.")
	addTool[engine.StopTaskInput, engine.Ack](server, caller, "task_stop",
		"Signal an active task and its process group. Defaults to TERM; supports INT, HUP, and KILL.")
	addTool[struct{}, engine.TaskListOutput](server, caller, "task_list",
		"List active and historical tasks so multiple workstreams can be coordinated without losing task IDs.")
	addTool[engine.AuditRecentInput, engine.AuditRecentOutput](server, caller, "audit_recent",
		"Read recent bounded local audit metadata (time, method, duration, success) without request arguments or result contents.")

	addTool[engine.FileReadInput, engine.FileReadOutput](server, caller, "fs_read",
		"Read a byte range from a regular file inside an allowed root (64 KiB by default; up to 256 KiB per call on stock Agents). Use next_offset to continue. The byte chunk limit is independent from snapshot hashing: files within the hash limit return a complete sha256 even when only one chunk is returned; an empty sha256 means the file is above that limit.")
	addTool[engine.FileWriteInput, engine.Ack](server, caller, "fs_write",
		"Rewrite or append UTF-8 text inside an allowed root. CWC limits the complete encoded tool arguments and HTTP request body to 8 MiB each; actual content must be smaller because JSON overhead counts. Use rewrite for new files or intentional full-file replacement. Existing rewrite requires expected_sha256 from fs_read and uses an atomic compare-and-replace; prefer fs_patch for localized source-code edits. Existing append also requires a snapshot unless mode=append_unchecked or unsafe_allow_unchecked_append=true is explicitly selected for log-style writes.")
	addTool[engine.FilePatchInput, engine.FilePatchOutput](server, caller, "fs_patch",
		"Before modifying an existing file, call fs_read and use the returned SHA-256. Prefer fs_patch over full-file fs_write for small surgical code edits. The patch fails if the exact old_text match count differs or the file changed since it was read, including a change during final compare-and-replace. Binary files containing NUL bytes or invalid UTF-8 are rejected.")
	addTool[engine.FileDeleteInput, engine.Ack](server, caller, "fs_delete",
		"Delete a regular file or, with allow_empty_dir=true, an empty directory inside an allowed root. Read an existing file first and pass expected_sha256; symlinks, hardlinks, protected paths, recursive deletion, and root deletion are rejected.")
	addTool[engine.FileMoveInput, engine.FileMoveOutput](server, caller, "fs_move",
		"Safely move an existing regular file between paths inside allowed roots. Read the source first and pass expected_sha256. Existing destinations are never replaced by default; overwrite requires expected_destination_sha256 as an additional precondition. Symlinks and hardlinks are rejected.")
	addTool[engine.FileMkdirInput, engine.Ack](server, caller, "fs_mkdir",
		"Create a directory inside an allowed root, including missing parents. The operation is idempotent when the directory already exists and rejects symlink paths, protected paths, and non-directory collisions.")
	addTool[engine.FileListInput, engine.FileListOutput](server, caller, "fs_list",
		"List a directory tree with bounded depth while skipping common dependency/cache noise by default.")
	addTool[engine.FileSearchInput, engine.FileSearchOutput](server, caller, "fs_search",
		"Regex-search file paths or text content with bounded results and large/binary file protection.")
	addTool[engine.CheckpointWriteInput, engine.Ack](server, caller, "checkpoint_write",
		"Persist concise workspace progress, decisions, risks, and next steps so a later agent/session can resume accurately.")
	addTool[engine.CheckpointReadInput, engine.CheckpointOutput](server, caller, "checkpoint_read",
		"Read the durable checkpoint for a workspace before resuming a long-running development effort.")
	if gatewayAvailable(caller) {
		addTool[struct{}, mcpgateway.ServersListOutput](server, caller, "mcp_servers_list",
			"List explicitly configured downstream MCP servers on this workstation, including enabled and exposure states.")
		addTool[mcpgateway.SearchInput, mcpgateway.SearchResult](server, caller, "mcp_tools_search",
			"Search enabled downstream MCP tools by keyword without loading their schemas. Use mcp_tool_inspect before calling.")
		addTool[mcpgateway.ToolInput, mcpgateway.ToolInfo](server, caller, "mcp_tool_inspect",
			"Read one downstream MCP tool's exact input/output JSON schemas before invoking it.")
		if mcpManagementAvailable(caller) {
			addTool[mcpgateway.ServerManageInput, mcpgateway.ServerManageOutput](server, caller, "mcp_server_manage",
				"Add, update, remove, enable, disable, expose, hide or test a downstream MCP server. Requires unrestricted shell permission on the workstation; adding a stdio server can execute code.")
		}
		addTool[mcpgateway.CallInput, mcpgateway.ToolResult](server, caller, "mcp_tool_call",
			"Invoke a tool on an explicitly enabled downstream MCP server. Arguments must match its inspected input schema; downstream permissions and side effects are independent of native filesystem/exec permissions.")
	}
	return server
}
