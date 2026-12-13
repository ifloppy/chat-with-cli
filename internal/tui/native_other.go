//go:build !android && !windows

package tui

import "errors"

const nativeAgentBackend = false

func startNativeAgent(_, _ string) error {
	return errors.New("native Agent backend unavailable")
}

func readNativeAgentLogs(_ string, _ int) []string { return nil }

func nativeServiceState(_ string) serviceState {
	return serviceState{Ready: true, Label: "Agent not running"}
}

func stopNativeAgent(_, _ string) error {
	return errors.New("no verified managed Agent handle on this platform")
}
