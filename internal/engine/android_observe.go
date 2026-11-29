package engine

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
)

var androidFocus = regexp.MustCompile(`(?m)^\s*mCurrentFocus=Window\{[^\n]*?\bu[0-9]+ ([A-Za-z0-9_.]+)/`)
var androidBounds = regexp.MustCompile(`^\[([0-9]{1,5}),([0-9]{1,5})\]\[([0-9]{1,5}),([0-9]{1,5})\]$`)

func (a *androidComputer) foreground(ctx context.Context, backend string) (string, error) {
	out, err := a.shell(ctx, backend, 2<<20, "/system/bin/dumpsys", "window", "windows")
	if err != nil {
		return "", err
	}
	match := androidFocus.FindSubmatch(out)
	if len(match) != 2 || !androidPackage.Match(match[1]) {
		return "", nil
	}
	return string(match[1]), nil
}

func (a *androidComputer) uiFind(ctx context.Context, backend string, in ComputerUIFindInput) (ComputerUIQueryOutput, error) {
	data, err := a.shell(ctx, backend, 2<<20, "/system/bin/uiautomator", "dump", "/proc/self/fd/1")
	if err != nil {
		return ComputerUIQueryOutput{}, err
	}
	return parseAndroidUI(ctx, data, in)
}

func parseAndroidUI(ctx context.Context, data []byte, in ComputerUIFindInput) (ComputerUIQueryOutput, error) {
	out := ComputerUIQueryOutput{Nodes: []ComputerUINode{}}
	start, end := bytes.Index(data, []byte("<hierarchy")), bytes.LastIndex(data, []byte("</hierarchy>"))
	if start < 0 || end < start {
		return out, errors.New("Android UI dump unavailable")
	}
	decoder := xml.NewDecoder(bytes.NewReader(data[start : end+len("</hierarchy>")]))
	depth, privateDepth := 0, 0
	maxDepth := androidLimit(in.MaxDepth, 8, 20)
	maxNodes := androidLimit(in.MaxNodes, 400, 2000)
	maxResults := androidLimit(in.MaxResults, 100, 500)
	for {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		token, err := decoder.Token()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return ComputerUIQueryOutput{}, errors.New("invalid Android UI dump")
		}
		switch elem := token.(type) {
		case xml.StartElement:
			depth++
			if elem.Name.Local != "node" || privateDepth != 0 {
				continue
			}
			if depth-2 > maxDepth {
				out.Truncated = true
				continue
			}
			if out.Visited == maxNodes {
				out.Truncated = true
				continue
			}
			out.Visited++
			attrs := make(map[string]string, len(elem.Attr))
			for _, attr := range elem.Attr {
				if len(attr.Value) <= 1024 {
					attrs[attr.Name.Local] = attr.Value
				}
			}
			if attrs["password"] != "false" {
				privateDepth = depth
				continue
			}
			node := androidUINode(attrs, depth-2)
			if androidUIMatches(node, in) {
				if len(out.Nodes) == maxResults {
					out.Truncated = true
				} else {
					out.Nodes = append(out.Nodes, node)
				}
			}
		case xml.EndElement:
			if depth == privateDepth {
				privateDepth = 0
			}
			depth--
		}
	}
}

func androidLimit(value, fallback, limit int) int {
	if value <= 0 {
		return fallback
	}
	return min(value, limit)
}

func androidUINode(attrs map[string]string, depth int) ComputerUINode {
	node := ComputerUINode{App: attrs["package"], Role: attrs["class"], Name: attrs["text"], Description: attrs["content-desc"], Depth: depth}
	if match := androidBounds.FindStringSubmatch(attrs["bounds"]); match != nil {
		x, _ := strconv.Atoi(match[1])
		y, _ := strconv.Atoi(match[2])
		right, _ := strconv.Atoi(match[3])
		bottom, _ := strconv.Atoi(match[4])
		node.Bounds = ComputerUIBounds{X: x, Y: y, Width: right - x, Height: bottom - y}
		if node.Bounds.Width > 0 && node.Bounds.Height > 0 {
			node.States = []string{"showing", "visible"}
		}
	}
	for _, state := range []string{"enabled", "focused", "selected", "checked"} {
		if attrs[state] == "true" {
			node.States = append(node.States, state)
		}
	}
	if attrs["clickable"] == "true" && attrs["enabled"] == "true" && node.Bounds.Width > 0 && node.Bounds.Height > 0 {
		node.Actions = []ComputerUIAction{{Name: "tap", Description: "Tap the center of this Android UI element"}}
	}
	return node
}

func androidUIMatches(node ComputerUINode, in ComputerUIFindInput) bool {
	query := strings.ToLower(strings.TrimSpace(in.Query))
	if !strings.Contains(strings.ToLower(node.App), strings.ToLower(strings.TrimSpace(in.AppName))) ||
		(in.Role != "" && !strings.EqualFold(node.Role, in.Role)) ||
		(!strings.Contains(strings.ToLower(node.Name), query) && !strings.Contains(strings.ToLower(node.Description), query) && !strings.Contains(strings.ToLower(node.Role), query)) {
		return false
	}
	for _, state := range in.RequiredStates {
		found := false
		for _, actual := range node.States {
			found = found || strings.EqualFold(state, actual)
		}
		if !found {
			return false
		}
	}
	return true
}

func (e *Engine) androidUIFind(ctx context.Context, in ComputerUIFindInput) (ComputerUIQueryOutput, error) {
	if err := e.requireUIRead(); err != nil {
		return ComputerUIQueryOutput{}, err
	}
	a := e.android
	if err := a.lock(ctx); err != nil {
		return ComputerUIQueryOutput{}, err
	}
	defer a.unlock()
	backend, err := a.backend(ctx)
	if err != nil {
		return ComputerUIQueryOutput{}, err
	}
	return a.uiFind(ctx, backend, in)
}

func (e *Engine) androidUIInvoke(ctx context.Context, in ComputerUIInvokeInput) (ComputerUIInvokeOutput, error) {
	var out ComputerUIInvokeOutput
	if err := e.requireUIRead(); err != nil {
		return out, err
	}
	err := e.androidControl(ctx, func(a *androidComputer, backend string) error {
		if strings.TrimSpace(in.Query) == "" || (in.Action != "" && in.Action != "tap") || in.TimeoutMS != 0 || in.PollIntervalMS != 0 {
			return errors.New("Android semantic invoke requires a nonempty query and supports only immediate tap")
		}
		before, err := a.geometry(ctx, backend)
		if err != nil {
			return err
		}
		found, err := a.uiFind(ctx, backend, ComputerUIFindInput{
			AppName: in.AppName, Query: in.Query, Role: in.Role, RequiredStates: defaultInvokeStates(in.RequiredStates),
			MaxDepth: in.MaxDepth, MaxNodes: in.MaxNodes, MaxResults: 2,
		})
		if err != nil {
			return err
		}
		out.Matched = len(found.Nodes)
		switch {
		case found.Truncated || out.Matched > 1:
			out.Status = "ambiguous"
		case out.Matched == 0:
			out.Status = "not_found"
		case len(found.Nodes[0].Actions) == 0:
			out.Status = "no_action"
		default:
			node := found.Nodes[0]
			app, err := a.foreground(ctx, backend)
			if err != nil {
				return err
			}
			after, err := a.geometry(ctx, backend)
			if err != nil {
				return err
			}
			b := node.Bounds
			if app == "" || app != node.App || before != after || b.X+b.Width > after.width || b.Y+b.Height > after.height {
				out.Status = "stale"
				return nil
			}
			err = a.input(ctx, backend, "tap", strconv.Itoa(b.X+b.Width/2), strconv.Itoa(b.Y+b.Height/2))
			if err != nil {
				return err
			}
			out.Status, out.Action, out.Node = "ok", "tap", &node
		}
		return nil
	})
	return out, err
}

func (e *Engine) androidObserve(ctx context.Context, in ComputerObserveInput, mode string) (ComputerObserveOutput, error) {
	out := ComputerObserveOutput{Info: e.ComputerInfo()}
	if !e.cfg.AllowScreen && mode == "always" {
		return out, errors.New("Android screen capture is disabled")
	}
	if (in.IncludeUI || in.Foreground) && !e.cfg.AllowAccessibility {
		return out, errors.New("Android UI dump and foreground inspection require accessibility permission")
	}
	if e.cfg.AllowScreen && mode != "never" {
		format := in.Format
		if format == "" {
			format = "jpeg"
		}
		quality := in.JPEGQuality
		if quality == 0 {
			quality = 70
		}
		shot, err := e.Screenshot(ctx, ComputerScreenshotInput{Format: format, JPEGQuality: quality})
		if err != nil {
			return out, err
		}
		out.Screenshot, out.ScreenshotReason = &shot, "android_visual"
	}
	if in.IncludeUI {
		ui, err := e.androidUIFind(ctx, ComputerUIFindInput{
			AppName: in.AppName, Query: in.Query, Role: in.Role, RequiredStates: in.RequiredStates,
			MaxDepth: in.MaxDepth, MaxNodes: in.MaxNodes, MaxResults: androidLimit(in.MaxResults, 80, 200),
		})
		if err != nil {
			out.UIError = err.Error()
		} else {
			out.UI = ui
		}
	}
	if in.Foreground {
		a := e.android
		backend, err := a.backend(ctx)
		if err == nil {
			out.Foreground, err = a.foreground(ctx, backend)
		}
		if err != nil && out.UIError == "" {
			out.UIError = err.Error()
		}
	}
	return out, ctx.Err()
}
