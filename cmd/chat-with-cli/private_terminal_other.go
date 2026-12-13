//go:build !linux || android

package main

import (
	"context"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
)

func privateTTYAvailable() bool                                                     { return false }
func confirmPrivateTTY(context.Context, deviceidentity.OwnerChallenge, string) bool { return false }
