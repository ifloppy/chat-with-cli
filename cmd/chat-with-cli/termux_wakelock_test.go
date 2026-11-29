package main

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestManageTermuxWakeLock(t *testing.T) {
	tests := []struct {
		name                           string
		android, enabled, unlock, fail bool
		want                           []string
	}{
		{name: "desktop", enabled: true},
		{name: "disabled", android: true},
		{name: "shared lock retained", android: true, enabled: true, want: []string{"termux-wake-lock"}},
		{name: "explicit release", android: true, enabled: true, unlock: true, want: []string{"termux-wake-lock", "termux-wake-unlock"}},
		{name: "failed acquisition", android: true, enabled: true, unlock: true, fail: true, want: []string{"termux-wake-lock"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls []string
			ctx, cancel := context.WithCancel(context.Background())
			run := func(ctx context.Context, name string) error {
				if ctx.Err() != nil {
					t.Fatalf("canceled context for %s", name)
				}
				calls = append(calls, name)
				if tt.fail {
					return errors.New("unavailable")
				}
				return nil
			}
			stop := manageTermuxWakeLock(ctx, tt.android, tt.enabled, tt.unlock, run, t.Logf)
			cancel()
			stop()
			if !reflect.DeepEqual(calls, tt.want) {
				t.Fatalf("calls = %v, want %v", calls, tt.want)
			}
		})
	}
}
