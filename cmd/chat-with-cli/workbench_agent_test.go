package main

import (
	"flag"
	"testing"

	"github.com/ifloppy/chat-with-cli/internal/agent"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
)

func TestWorkbenchOptInRejectsLegacyAndMixedApproval(t *testing.T) {
	id, err := deviceidentity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		enabled, legacy, missing bool
		mode                     string
	}{
		{false, false, false, approvalConfigured},
		{true, true, false, approvalConfigured},
		{true, false, true, approvalConfigured},
		{true, false, false, approvalAsk},
		{true, false, false, approvalAllowAll},
	} {
		client := &agent.Client{Identity: id, DeviceID: id.ID()}
		if tc.legacy {
			client.Token = "test-fixture"
		}
		if tc.missing {
			client.Identity = nil
		}
		fs := flag.NewFlagSet("agent", flag.ContinueOnError)
		opts := addWorkbenchAgentFlags(fs)
		if tc.enabled {
			if err := fs.Parse([]string{"--workbench-terminal"}); err != nil {
				t.Fatal(err)
			}
		}
		if err := opts.configure(fs, client, tc.mode, "", nil); (err != nil) != tc.enabled || len(client.Workbench) != 0 {
			t.Fatalf("unexpected opt-in behavior %+v: %v", tc, err)
		}
	}
}
