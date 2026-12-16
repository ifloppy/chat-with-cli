package engine

import "time"

const (
	// DefaultMaxReadChunkBytes bounds one fs_read/task_read response. It is
	// deliberately independent from the limits used for hashing and patching.
	DefaultFileReadBytes     = 64 * 1024
	DefaultMaxReadChunkBytes = 256 * 1024
	DefaultMaxHashBytes      = 64 << 20
	DefaultMaxPatchBytes     = 16 << 20
)

type Config struct {
	Roots                []string
	AllowFileWrite       bool
	AllowBrowserFiles    bool
	AllowBrowserUploads  bool
	AllowExec            bool
	ExecSandbox          string
	AllowScreen          bool
	AllowAccessibility   bool
	AllowComputerControl bool
	AndroidBackend       string
	AndroidADBSerial     string
	ComputerPersistMode  string
	StateDir             string
	KillSwitchPath       string
	ProtectedPaths       []string
	RedactLineTerms      []string
	// MaxReadBytes is retained as a source-compatible alias for older callers.
	// When MaxReadChunkBytes is zero, New uses this value for the read chunk
	// limit. New always normalizes both fields to the effective chunk size.
	MaxReadBytes      int
	MaxReadChunkBytes int
	MaxHashBytes      int64
	MaxPatchBytes     int64
	MaxTaskLogBytes   int64
	MaxActiveTasks    int
}

type StartTaskInput struct {
	Command string            `json:"command" jsonschema:"shell command to run in a PTY"`
	Cwd     string            `json:"cwd,omitempty" jsonschema:"working directory; must be inside an allowed root"`
	Name    string            `json:"name,omitempty" jsonschema:"human readable task name"`
	Env     map[string]string `json:"env,omitempty" jsonschema:"additional environment variables"`
}

type ReadTaskInput struct {
	TaskID string `json:"task_id" jsonschema:"task id returned by task_start"`
	Offset int64  `json:"offset,omitempty" jsonschema:"byte offset in the persistent task log"`
	Limit  int    `json:"limit,omitempty" jsonschema:"maximum bytes to return"`
}

type WaitTaskInput struct {
	TaskID    string `json:"task_id" jsonschema:"task id returned by task_start"`
	Offset    int64  `json:"offset,omitempty" jsonschema:"byte offset in the persistent task log"`
	Limit     int    `json:"limit,omitempty" jsonschema:"maximum bytes to return"`
	TimeoutMS int    `json:"timeout_ms,omitempty" jsonschema:"long-poll timeout; defaults to 15000 and max 30000"`
}

type SendTaskInput struct {
	TaskID string `json:"task_id"`
	Input  string `json:"input" jsonschema:"bytes/text to write to the task PTY"`
}

type StopTaskInput struct {
	TaskID string `json:"task_id"`
	Signal string `json:"signal,omitempty" jsonschema:"TERM, INT, HUP, or KILL; defaults to TERM"`
}

type FileReadInput struct {
	Path   string `json:"path"`
	Offset int64  `json:"offset,omitempty" jsonschema:"byte offset"`
	Limit  int    `json:"limit,omitempty" jsonschema:"maximum bytes to return"`
}

type FileWriteInput struct {
	Path                       string `json:"path"`
	Content                    string `json:"content"`
	Mode                       string `json:"mode,omitempty" jsonschema:"rewrite, append, or append_unchecked"`
	ExpectedSHA256             string `json:"expected_sha256,omitempty" jsonschema:"SHA-256 from fs_read; required when rewriting or appending to an existing file unless unsafe_allow_unchecked_append is true"`
	UnsafeAllowUncheckedAppend bool   `json:"unsafe_allow_unchecked_append,omitempty" jsonschema:"explicitly allow an append without a snapshot hash; use only for log-style concurrent append; mode=append_unchecked is an equivalent explicit opt-in"`
}

type FileDeleteInput struct {
	Path           string `json:"path" jsonschema:"file or empty directory inside an allowed root"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty" jsonschema:"SHA-256 from fs_read; required when deleting an existing regular file"`
	AllowEmptyDir  bool   `json:"allow_empty_dir,omitempty" jsonschema:"allow deletion of an empty directory; recursive deletion is never supported"`
}

type FileMoveInput struct {
	Source                    string `json:"source" jsonschema:"existing regular file inside an allowed root"`
	Destination               string `json:"destination" jsonschema:"new path inside an allowed root"`
	ExpectedSHA256            string `json:"expected_sha256" jsonschema:"SHA-256 from fs_read for the source file"`
	Overwrite                 bool   `json:"overwrite,omitempty" jsonschema:"explicitly allow replacing an existing destination; requires expected_destination_sha256"`
	ExpectedDestinationSHA256 string `json:"expected_destination_sha256,omitempty" jsonschema:"SHA-256 from fs_read for the existing destination when overwrite is true"`
}

type FileMoveOutput struct {
	Source      string `json:"source"`
	Destination string `json:"destination"`
}

type FileMkdirInput struct {
	Path string `json:"path" jsonschema:"directory path inside an allowed root"`
}

type FileListInput struct {
	Path  string `json:"path"`
	Depth int    `json:"depth,omitempty" jsonschema:"maximum recursion depth, default 1"`
}

type FileSearchInput struct {
	Path       string `json:"path"`
	Pattern    string `json:"pattern" jsonschema:"regular expression"`
	Kind       string `json:"kind,omitempty" jsonschema:"files or content"`
	MaxResults int    `json:"max_results,omitempty"`
}

type CheckpointWriteInput struct {
	Workspace string `json:"workspace" jsonschema:"workspace directory"`
	Content   string `json:"content" jsonschema:"durable context for the next agent turn/session"`
}

type CheckpointReadInput struct {
	Workspace string `json:"workspace"`
}

type TaskInfo struct {
	ID           string     `json:"id"`
	Name         string     `json:"name,omitempty"`
	Command      string     `json:"command"`
	Cwd          string     `json:"cwd"`
	PID          int        `json:"pid"`
	State        string     `json:"state"`
	ExitCode     *int       `json:"exit_code,omitempty"`
	StartedAt    time.Time  `json:"started_at"`
	EndedAt      *time.Time `json:"ended_at,omitempty"`
	LogTruncated bool       `json:"log_truncated,omitempty"`
}

type ReadTaskOutput struct {
	Task       TaskInfo `json:"task"`
	Output     string   `json:"output"`
	NextOffset int64    `json:"next_offset"`
	EOF        bool     `json:"eof"`
}

type FileReadOutput struct {
	Path       string `json:"path"`
	Content    string `json:"content"`
	NextOffset int64  `json:"next_offset"`
	EOF        bool   `json:"eof"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256,omitempty"`
}

type FileEntry struct {
	Path string `json:"path"`
	Type string `json:"type"`
	Size int64  `json:"size,omitempty"`
}

type FileSearchHit struct {
	Path string `json:"path"`
	Line int    `json:"line,omitempty"`
	Text string `json:"text,omitempty"`
}

type SystemInfoOutput struct {
	Hostname             string   `json:"hostname"`
	OS                   string   `json:"os"`
	Arch                 string   `json:"arch"`
	PID                  int      `json:"pid"`
	Roots                []string `json:"roots"`
	AllowFileWrite       bool     `json:"allow_file_write"`
	AllowExec            bool     `json:"allow_exec"`
	ExecSandbox          string   `json:"exec_sandbox"`
	AllowScreen          bool     `json:"allow_screen"`
	AllowAccessibility   bool     `json:"allow_accessibility"`
	AllowComputerControl bool     `json:"allow_computer_control"`
	MaxActiveTasks       int      `json:"max_active_tasks"`
	MaxReadChunkBytes    int      `json:"max_read_chunk_bytes"`
	MaxHashBytes         int64    `json:"max_hash_bytes"`
	MaxPatchBytes        int64    `json:"max_patch_bytes"`
	KillSwitchActive     bool     `json:"kill_switch_active"`
}

type TaskListOutput struct {
	Tasks []TaskInfo `json:"tasks"`
}

type AuditEvent struct {
	ID         string    `json:"id"`
	Time       time.Time `json:"time"`
	Method     string    `json:"method"`
	DurationMS int64     `json:"duration_ms"`
	OK         bool      `json:"ok"`
}

type AuditRecentInput struct {
	Limit int `json:"limit,omitempty" jsonschema:"number of recent audit events; default 100, max 500"`
}

type AuditRecentOutput struct {
	Events []AuditEvent `json:"events"`
}

type FileListOutput struct {
	Entries []FileEntry `json:"entries"`
}

type FileSearchOutput struct {
	Hits      []FileSearchHit `json:"hits"`
	Truncated bool            `json:"truncated"`
}

type Ack struct {
	OK bool `json:"ok"`
}

type CheckpointOutput struct {
	Workspace string `json:"workspace"`
	Content   string `json:"content"`
}

type FilePatchInput struct {
	Path           string `json:"path"`
	OldText        string `json:"old_text" jsonschema:"exact text that must already exist"`
	NewText        string `json:"new_text" jsonschema:"replacement text"`
	Expected       int    `json:"expected,omitempty" jsonschema:"required match count; defaults to 1"`
	ExpectedSHA256 string `json:"expected_sha256" jsonschema:"SHA-256 from fs_read; required so patches fail if the file changed since it was read"`
}

type FilePatchOutput struct {
	Path         string `json:"path"`
	Replacements int    `json:"replacements"`
}

type ComputerInfoOutput struct {
	ScreenAllowed          bool   `json:"screen_allowed"`
	ScreenAvailable        bool   `json:"screen_available"`
	InputAvailable         bool   `json:"input_available"`
	AccessibilityAvailable bool   `json:"accessibility_available"`
	DesktopError           string `json:"desktop_error,omitempty"`
	AccessibilityAllowed   bool   `json:"accessibility_allowed"`
	ControlAllowed         bool   `json:"control_allowed"`
	SessionType            string `json:"session_type,omitempty"`
	Desktop                string `json:"desktop,omitempty"`
	ScreenshotBackend      string `json:"screenshot_backend,omitempty"`
	InputBackend           string `json:"input_backend,omitempty"`
	AccessibilityBackend   string `json:"accessibility_backend,omitempty"`
	ComputerPersistMode    string `json:"computer_persist_mode,omitempty"`
	PortalSessionActive    bool   `json:"portal_session_active,omitempty"`
}

type FileReadImageInput struct {
	Path          string `json:"path"`
	ImageDelivery string `json:"image_delivery,omitempty" jsonschema:"native (default) or bridge; bridge returns bounded image bytes in structured output for programmatic visual adapters"`
}

type ComputerFrame struct {
	ID        string           `json:"id"`
	RawWidth  int              `json:"raw_width"`
	RawHeight int              `json:"raw_height"`
	Display   int              `json:"display"`
	Rotation  *int             `json:"rotation,omitempty"`
	Crop      ComputerUIBounds `json:"crop"`
}

type ComputerScreenshotInput struct {
	ImageDelivery string            `json:"image_delivery,omitempty" jsonschema:"native (default) or bridge; bridge returns bounded image bytes in structured output for programmatic visual adapters"`
	Crop          *ComputerUIBounds `json:"crop,omitempty" jsonschema:"Android crop in raw screen pixels"`
	ResizeWidth   int               `json:"resize_width,omitempty" jsonschema:"Android output bounding width"`
	ResizeHeight  int               `json:"resize_height,omitempty" jsonschema:"Android output bounding height"`
	Stretch       bool              `json:"stretch,omitempty" jsonschema:"Android resize may change aspect ratio when true"`
	Format        string            `json:"format,omitempty" jsonschema:"png or jpeg; defaults to png"`
	JPEGQuality   int               `json:"jpeg_quality,omitempty" jsonschema:"1-100; defaults to 85"`
}

type ComputerScreenshotOutput struct {
	Frame    *ComputerFrame `json:"frame,omitempty"`
	MIMEType string         `json:"mime_type"`
	Data     []byte         `json:"data"`
	Width    int            `json:"width"`
	Height   int            `json:"height"`
}

// BridgeImage is an opt-in MCP compatibility envelope, not part of Agent RPC.
type BridgeImage struct {
	Type     string `json:"type"`
	MIMEType string `json:"mimeType"`
	Data     string `json:"data" jsonschema:"Base64 encoded image; decode programmatically and pass to a visual input adapter, not to the language model as text"`
}

type ComputerScreenshotMetaOutput struct {
	Frame    *ComputerFrame `json:"frame,omitempty"`
	MIMEType string         `json:"mime_type"`
	Width    int            `json:"width"`
	Height   int            `json:"height"`
	Image    *BridgeImage   `json:"image,omitempty"`
}

type ComputerMoveInput struct {
	Space   string `json:"space,omitempty"`
	FrameID string `json:"frame_id,omitempty"`
	X       int    `json:"x"`
	Y       int    `json:"y"`
}
type ComputerClickInput struct {
	Button string `json:"button,omitempty"`
	Clicks int    `json:"clicks,omitempty"`
}
type ComputerScrollInput struct {
	DX int `json:"dx,omitempty"`
	DY int `json:"dy,omitempty"`
}
type ComputerTypeInput struct {
	Text    string `json:"text"`
	DelayMS int    `json:"delay_ms,omitempty"`
}
type ComputerKeyInput struct {
	Keys string `json:"keys" jsonschema:"key chord such as ctrl+shift+p or Return"`
}

type ComputerUIBounds struct {
	X      int `json:"x"`
	Y      int `json:"y"`
	Width  int `json:"width"`
	Height int `json:"height"`
}

type ComputerUIAction struct {
	Index       int    `json:"index"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	KeyBinding  string `json:"key_binding,omitempty"`
}

type ComputerUINode struct {
	Ref         string             `json:"ref"`
	App         string             `json:"app,omitempty"`
	Role        string             `json:"role,omitempty"`
	Name        string             `json:"name,omitempty"`
	Description string             `json:"description,omitempty"`
	Bounds      ComputerUIBounds   `json:"bounds"`
	Actions     []ComputerUIAction `json:"actions,omitempty"`
	States      []string           `json:"states,omitempty"`
	ChildCount  int                `json:"child_count"`
	Depth       int                `json:"depth"`
}

type ComputerUITreeInput struct {
	AppName  string `json:"app_name,omitempty" jsonschema:"optional application name substring"`
	MaxDepth int    `json:"max_depth,omitempty" jsonschema:"default 8; max 20"`
	MaxNodes int    `json:"max_nodes,omitempty" jsonschema:"default 400; max 2000"`
}

type ComputerUIFindInput struct {
	AppName        string   `json:"app_name,omitempty" jsonschema:"optional application name substring"`
	Query          string   `json:"query,omitempty" jsonschema:"case-insensitive name, description, or role substring"`
	Role           string   `json:"role,omitempty" jsonschema:"optional exact AT-SPI role name"`
	RequiredStates []string `json:"required_states,omitempty" jsonschema:"optional states such as showing, visible, enabled, focused"`
	MaxDepth       int      `json:"max_depth,omitempty"`
	MaxNodes       int      `json:"max_nodes,omitempty"`
	MaxResults     int      `json:"max_results,omitempty" jsonschema:"default 100; max 500"`
}

type ComputerUIWaitInput struct {
	ComputerUIFindInput
	TimeoutMS      int `json:"timeout_ms,omitempty" jsonschema:"default 5000; max 30000"`
	PollIntervalMS int `json:"poll_interval_ms,omitempty" jsonschema:"default 250; min 100; max 2000"`
}

type ComputerUIQueryOutput struct {
	Nodes     []ComputerUINode `json:"nodes"`
	Visited   int              `json:"visited"`
	Truncated bool             `json:"truncated"`
}

type ComputerUIRefInput struct {
	Ref string `json:"ref" jsonschema:"opaque ref returned by computer_ui_tree or computer_ui_find"`
}

type ComputerUIActionInput struct {
	Ref    string `json:"ref" jsonschema:"opaque ref returned by computer_ui_tree or computer_ui_find"`
	Action string `json:"action,omitempty" jsonschema:"semantic action name; preferred over index"`
	Index  int    `json:"index,omitempty" jsonschema:"zero-based action index; defaults to 0"`
}

type ComputerUIActionOutput struct {
	OK     bool   `json:"ok"`
	Index  int    `json:"index"`
	Action string `json:"action"`
}

type ComputerUIInvokeInput struct {
	AppName        string   `json:"app_name,omitempty" jsonschema:"optional application name substring"`
	Query          string   `json:"query,omitempty" jsonschema:"name, description, or role substring used to select one element"`
	Role           string   `json:"role,omitempty" jsonschema:"optional exact AT-SPI role name"`
	RequiredStates []string `json:"required_states,omitempty" jsonschema:"defaults to showing, visible, enabled"`
	Action         string   `json:"action,omitempty" jsonschema:"semantic action name; when omitted the element must expose exactly one action"`
	MaxDepth       int      `json:"max_depth,omitempty"`
	MaxNodes       int      `json:"max_nodes,omitempty"`
	TimeoutMS      int      `json:"timeout_ms,omitempty" jsonschema:"optional wait for not_found; max 30000"`
	PollIntervalMS int      `json:"poll_interval_ms,omitempty" jsonschema:"default 250; min 100; max 2000"`
}

type ComputerUIInvokeOutput struct {
	Status     string           `json:"status"`
	Message    string           `json:"message,omitempty"`
	Matched    int              `json:"matched"`
	Node       *ComputerUINode  `json:"node,omitempty"`
	Candidates []ComputerUINode `json:"candidates,omitempty"`
	Index      int              `json:"index,omitempty"`
	Action     string           `json:"action,omitempty"`
}

type ComputerUIGetTextInput struct {
	AppName        string   `json:"app_name,omitempty" jsonschema:"optional application name substring"`
	Query          string   `json:"query,omitempty" jsonschema:"name, description, or role substring used to select one text element"`
	Role           string   `json:"role,omitempty" jsonschema:"optional exact AT-SPI role name"`
	RequiredStates []string `json:"required_states,omitempty" jsonschema:"defaults to showing and visible"`
	MaxCharacters  int      `json:"max_characters,omitempty" jsonschema:"defaults to 4096; max 65536"`
	MaxDepth       int      `json:"max_depth,omitempty"`
	MaxNodes       int      `json:"max_nodes,omitempty"`
	TimeoutMS      int      `json:"timeout_ms,omitempty" jsonschema:"optional wait for not_found; max 30000"`
	PollIntervalMS int      `json:"poll_interval_ms,omitempty" jsonschema:"default 250; min 100; max 2000"`
}

type ComputerUIGetTextOutput struct {
	Status         string           `json:"status"`
	Message        string           `json:"message,omitempty"`
	Matched        int              `json:"matched"`
	Node           *ComputerUINode  `json:"node,omitempty"`
	Candidates     []ComputerUINode `json:"candidates,omitempty"`
	Text           string           `json:"text,omitempty"`
	CharacterCount int              `json:"character_count,omitempty"`
	Truncated      bool             `json:"truncated,omitempty"`
}

type ComputerUISetTextInput struct {
	AppName        string   `json:"app_name,omitempty" jsonschema:"optional application name substring"`
	Query          string   `json:"query,omitempty" jsonschema:"name, description, or role substring used to select one editable element"`
	Role           string   `json:"role,omitempty" jsonschema:"optional exact AT-SPI role name"`
	RequiredStates []string `json:"required_states,omitempty" jsonschema:"defaults to showing, visible, enabled"`
	Text           string   `json:"text"`
	MaxDepth       int      `json:"max_depth,omitempty"`
	MaxNodes       int      `json:"max_nodes,omitempty"`
	TimeoutMS      int      `json:"timeout_ms,omitempty" jsonschema:"optional wait for not_found; max 30000"`
	PollIntervalMS int      `json:"poll_interval_ms,omitempty" jsonschema:"default 250; min 100; max 2000"`
}

type ComputerUISetTextOutput struct {
	Status     string           `json:"status"`
	Message    string           `json:"message,omitempty"`
	Matched    int              `json:"matched"`
	Node       *ComputerUINode  `json:"node,omitempty"`
	Candidates []ComputerUINode `json:"candidates,omitempty"`
	Characters int              `json:"characters,omitempty"`
}

type ComputerObserveInput struct {
	ImageDelivery  string   `json:"image_delivery,omitempty" jsonschema:"native (default) or bridge; bridge returns bounded image bytes in structured output for programmatic visual adapters"`
	IncludeUI      bool     `json:"include_ui,omitempty" jsonschema:"request an optional Android UI dump"`
	Foreground     bool     `json:"foreground,omitempty" jsonschema:"request the Android foreground package"`
	AppName        string   `json:"app_name,omitempty"`
	Query          string   `json:"query,omitempty"`
	Role           string   `json:"role,omitempty"`
	RequiredStates []string `json:"required_states,omitempty" jsonschema:"defaults to showing and visible"`
	MaxDepth       int      `json:"max_depth,omitempty"`
	MaxNodes       int      `json:"max_nodes,omitempty"`
	MaxResults     int      `json:"max_results,omitempty" jsonschema:"defaults to 80; max 200"`
	Screenshot     string   `json:"screenshot,omitempty" jsonschema:"auto, always, or never; defaults to auto"`
	Format         string   `json:"format,omitempty" jsonschema:"png or jpeg; defaults to jpeg for observe screenshots"`
	JPEGQuality    int      `json:"jpeg_quality,omitempty" jsonschema:"1-100; defaults to 70 for observe screenshots"`
}

type ComputerObserveOutput struct {
	Foreground       string                    `json:"foreground,omitempty"`
	UIError          string                    `json:"ui_error,omitempty"`
	Info             ComputerInfoOutput        `json:"info"`
	UI               ComputerUIQueryOutput     `json:"ui"`
	Screenshot       *ComputerScreenshotOutput `json:"screenshot,omitempty"`
	ScreenshotReason string                    `json:"screenshot_reason,omitempty"`
}

type ComputerObserveMetaOutput struct {
	Foreground       string                        `json:"foreground,omitempty"`
	UIError          string                        `json:"ui_error,omitempty"`
	Info             ComputerInfoOutput            `json:"info"`
	UI               ComputerUIQueryOutput         `json:"ui"`
	Screenshot       *ComputerScreenshotMetaOutput `json:"screenshot,omitempty"`
	ScreenshotReason string                        `json:"screenshot_reason,omitempty"`
}
