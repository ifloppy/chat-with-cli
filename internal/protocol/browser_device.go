package protocol

const (
	MethodBrowserResources  = "browser_resources"
	MethodBrowserFiles      = "browser_files"
	FeatureBrowserResources = "browser_resources_v1"
	FeatureBrowserFiles     = "browser_files_v1"
	BrowserDirectoryLimit   = 200
	BrowserRootsLimit       = 16
	BrowserPathLimit        = 1024
)

func BrowserDeviceFeature(method string) string {
	switch method {
	case MethodBrowserResources:
		return FeatureBrowserResources
	case MethodBrowserFiles:
		return FeatureBrowserFiles
	case MethodBrowserUpload:
		return FeatureBrowserUpload
	default:
		return ""
	}
}

type BrowserResourceSnapshot struct {
	CPUPercent      *float64 `json:"cpu_percent,omitempty"`
	MemoryTotal     uint64   `json:"memory_total,omitempty"`
	MemoryAvailable uint64   `json:"memory_available,omitempty"`
}

type BrowserFilesQuery struct {
	Root int    `json:"root"`
	Path string `json:"path,omitempty"`
}

type BrowserFileEntry struct {
	Name      string `json:"name"`
	Directory bool   `json:"directory"`
}

type BrowserFilesSnapshot struct {
	Roots     []string           `json:"roots"`
	Entries   []BrowserFileEntry `json:"entries,omitempty"`
	Truncated bool               `json:"truncated,omitempty"`
}
