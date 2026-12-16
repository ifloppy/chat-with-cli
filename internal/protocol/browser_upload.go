package protocol

const (
	MethodBrowserUpload  = "browser_upload"
	FeatureBrowserUpload = "browser_upload_v1"

	MaxBrowserUploadBytes   = 32 << 20
	BrowserUploadChunkBytes = 256 << 10
	// JSON contains the base64-encoded internal device chunk plus metadata.
	MaxBrowserUploadRPCBytes = 360 << 10
)

type BrowserUploadRequest struct {
	Phase             string `json:"phase"`
	ID                string `json:"upload_id"`
	Root              int    `json:"root,omitempty"`
	Path              string `json:"path,omitempty"`
	Name              string `json:"name,omitempty"`
	Size              int64  `json:"size,omitempty"`
	Offset            int64  `json:"offset,omitempty"`
	Chunk             []byte `json:"chunk,omitempty"`
	SHA256            string `json:"sha256,omitempty"`
	CommitByUnixMilli int64  `json:"commit_by_unix_milli,omitempty"`
}

type BrowserUploadReply struct {
	Accepted  int64  `json:"accepted"`
	SHA256    string `json:"sha256,omitempty"`
	Committed bool   `json:"committed,omitempty"`
}
