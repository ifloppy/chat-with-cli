//go:build !linux || android

package main

func privateApprovalFile(string) bool { return false }
