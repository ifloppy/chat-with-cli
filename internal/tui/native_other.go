//go:build !android && !windows

package tui

import "errors"

const nativeAgentBackend = false

func startNativeAgent(_, _ string) error {
	return errors.New("native Agent backend unavailable")
}

func readNativeAgentLogs(_ string, _ int) []string { return nil }

func nativeServiceState() serviceState { return serviceState{Label: "no managed Agent"} }
