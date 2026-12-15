package oauthserver

import (
	"errors"
	"net/url"
	"time"
)

// These are Relay tool-family permissions, not an operating-system sandbox.
// Shell, GUI input, file writes and arbitrary downstream MCPs may provide
// indirect access to other capabilities on the workstation.
type sharePermissions uint16

const (
	shareFileRead sharePermissions = 1 << iota
	shareFileWrite
	shareShell
	shareScreenRead
	shareGUI
	shareMCPCall
	shareMCPManage
	shareAll = shareFileRead | shareFileWrite | shareShell | shareScreenRead | shareGUI | shareMCPCall | shareMCPManage
)

var sharePermissionOptions = []struct {
	Key, Label string
	Bit        sharePermissions
}{
	{"file-read", "File read", shareFileRead},
	{"file-write", "File write", shareFileWrite},
	{"shell", "Shell execution", shareShell},
	{"screen-read", "Screen and UI read", shareScreenRead},
	{"gui", "GUI control", shareGUI},
	{"mcp-call", "Downstream MCP calls", shareMCPCall},
	{"mcp-manage", "Downstream MCP management", shareMCPManage},
}

func (g deviceShare) permissions() sharePermissions {
	// Alpha.11 grants predate the bitmask and explicitly granted full access.
	if g.Permissions == 0 {
		return shareAll
	}
	return g.Permissions
}
func (g deviceShare) permissionLabels() []string {
	var labels []string
	for _, p := range sharePermissionOptions {
		if g.permissions()&p.Bit != 0 {
			labels = append(labels, p.Label)
		}
	}
	return labels
}
func parseSharePermissions(form url.Values) (sharePermissions, error) {
	switch form.Get("permission_profile") {
	case "": // Compatibility with already-open alpha.11 forms.
		return shareAll, nil
	case "read-only":
		return shareFileRead | shareScreenRead, nil
	case "browser":
		return shareScreenRead | shareGUI | shareMCPCall, nil
	case "developer":
		return shareFileRead | shareFileWrite | shareShell | shareMCPCall, nil
	case "full":
		return shareAll, nil
	case "custom":
		var mask sharePermissions
		for _, key := range form["permission"] {
			found := false
			for _, p := range sharePermissionOptions {
				if key == p.Key {
					mask |= p.Bit
					found = true
					break
				}
			}
			if !found {
				return 0, errors.New("unknown shared permission")
			}
		}
		if mask == 0 {
			return 0, errors.New("select at least one shared permission")
		}
		return mask, nil
	default:
		return 0, errors.New("unknown share permission profile")
	}
}

// Exact allowlist: new or unknown Agent tools do not inherit shared authority.
func shareToolPermission(method string) sharePermissions {
	switch method {
	case "computer_clipboard_set":
		return 0 // explicit owner-only capability, including for legacy full shares
	case "system_info", "fs_read", "fs_read_image", "fs_list", "fs_search", "checkpoint_read":
		return shareFileRead
	case "fs_write", "fs_patch", "fs_delete", "fs_move", "fs_mkdir", "checkpoint_write":
		return shareFileWrite
	case "task_start", "task_read", "task_wait", "task_list", "task_send", "task_stop", "audit_recent":
		return shareShell
	case "computer_info", "computer_screenshot", "computer_observe", "computer_ui_tree", "computer_ui_find", "computer_ui_wait", "computer_ui_get_text":
		return shareScreenRead
	case "computer_touch", "computer_launch", "computer_actions", "computer_click", "computer_key", "computer_move", "computer_scroll", "computer_type", "computer_ui_action", "computer_ui_focus", "computer_ui_invoke", "computer_ui_set_text":
		return shareGUI
	case "mcp_servers_list", "mcp_tools_search", "mcp_tool_inspect":
		return shareMCPCall | shareMCPManage
	case "mcp_tool_call":
		return shareMCPCall
	case "mcp_server_manage":
		return shareMCPManage
	default:
		return 0
	}
}
func (s *Server) deviceToolAllowedLocked(userID, route, method string, now time.Time) bool {
	if !s.resourceOwnedByUserLocked(userID, s.absolute("/mcp/"+route), "mcp") {
		return false
	}
	if s.devices[route] == userID {
		return true
	}
	g, ok := s.deviceShares[deviceShareKey(route, userID)]
	need := shareToolPermission(method)
	return ok && !g.pending() && s.shareValidLocked(g, now) && need != 0 && g.permissions()&need != 0
}
