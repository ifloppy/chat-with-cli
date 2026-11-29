package main

import (
	"context"
	"log"
	"os/exec"
	"runtime"
	"time"
)

type termuxWakeCommand func(context.Context, string) error

func runTermuxWakeCommand(ctx context.Context, name string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name)
	cmd.WaitDelay = time.Second
	return cmd.Run()
}

func startTermuxWakeLock(ctx context.Context, enabled, unlockOnStop bool) func() {
	return manageTermuxWakeLock(ctx, runtime.GOOS == "android", enabled, unlockOnStop, runTermuxWakeCommand, log.Printf)
}

// Termux provides one shared app-level lock rather than a lock owned by this
// Go process. Only release it automatically if the user explicitly opts in.
func manageTermuxWakeLock(ctx context.Context, android, enabled, unlockOnStop bool, run termuxWakeCommand, report func(string, ...any)) func() {
	if !android || !enabled {
		return func() {}
	}
	if err := run(ctx, "termux-wake-lock"); err != nil {
		report("Android: Termux wake lock request failed: %v; Agent will continue", err)
		return func() {}
	}
	report("Android: requested Termux CPU wake lock")
	return func() {
		if !unlockOnStop {
			report("Android: leaving shared Termux wake lock unchanged; release it from Termux if no other session needs it")
			return
		}
		if err := run(context.Background(), "termux-wake-unlock"); err != nil {
			report("Android: Termux wake unlock request failed: %v", err)
		}
	}
}
