package mcpserver

import (
	"encoding/json"
	"strconv"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/ifloppy/chat-with-cli/internal/engine"
)

// MaxHTTPRequestBodyBytes limits the complete JSON-RPC HTTP request, not
// a file or one field. Stdio does not have this HTTP envelope.
const MaxHTTPRequestBodyBytes = 8 << 20

func fileToolInputSchema[In any](caller Caller, name string) any {
	base := accountInputSchema[In](caller)
	if name != "fs_read" && name != "fs_write" {
		return base
	}
	schema, ok := base.(*jsonschema.Schema)
	if !ok {
		var err error
		schema, err = jsonschema.For[In](nil)
		if err != nil {
			panic(err)
		}
	}
	schema.Extra = map[string]any{
		"x-cwc-maxToolArgumentsJSONBytes":  engine.MaxToolArgsJSONBytes,
		"x-cwc-maxMCPHTTPRequestBodyBytes": MaxHTTPRequestBodyBytes,
	}
	if path := schema.Properties["path"]; path != nil {
		path.Description = "Agent-local path inside an approved root. Subject to the target filesystem's path and component limits and the JSON request budget; there is no separate CWC path length cap."
	}
	if name == "fs_read" {
		limit := schema.Properties["limit"]
		limit.Default = json.RawMessage(strconv.Itoa(engine.DefaultFileReadBytes))
		limit.Description = "Requested bytes per call: default 65536 (64 KiB), minimum effective positive read 1, default Agent maximum 262144 (256 KiB). Values <=0 select the default; values above the Agent limit are clamped. Use system_info.max_read_chunk_bytes for the selected Agent and next_offset to continue."
		// Keep old clients that explicitly send zero, negatives or too-large
		// limits working. These fields describe the effective, not accepted,
		// range; standard validation keywords would tighten the API.
		limit.Extra = map[string]any{"x-cwc-effectiveMinimumBytes": 1, "x-cwc-defaultAgentMaximumBytes": engine.DefaultMaxReadChunkBytes}
		zero := 0.0
		offset := schema.Properties["offset"]
		offset.Minimum = &zero // Already rejected by the Agent.
		offset.Default = json.RawMessage("0")
		offset.Description = "Non-negative byte offset, default 0. Use integers up to 9007199254740991 for exact JSON interoperability. The Agent stores a signed 64-bit offset, but larger MCP numbers may be rounded or rejected. Offsets beyond EOF are clamped to file size."
		offset.Extra = map[string]any{"x-cwc-largestExactlyPortableOffset": 9007199254740991}
	} else {
		content := schema.Properties["content"]
		content.Description = "UTF-8 text, not binary or base64. Must fit the 8388608-byte (8 MiB) limit on the complete encoded tool arguments, and the same limit on the complete HTTP JSON-RPC body when using HTTP. JSON fields, escaping and protocol overhead reduce usable content. No standalone character quota or guaranteed 8 MiB text capacity."
		content.Extra = map[string]any{"x-cwc-encoding": "UTF-8", "x-cwc-budgetIncludesJSONOverhead": true}
		if hash := schema.Properties["expected_sha256"]; hash != nil {
			hash.Description += ". A supplied hash must have 64 hexadecimal digits after trimming whitespace."
			hash.Extra = map[string]any{"x-cwc-normalizedHexDigits": 64}
		}
	}
	return schema
}
