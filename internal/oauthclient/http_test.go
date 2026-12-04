package oauthclient

import (
	"errors"
	"net"
	"net/url"
	"strings"
	"testing"
)

func TestSafeHTTPErrorDoesNotExposeURLOrNetworkDetails(t *testing.T) {
	raw := &url.Error{Op: "Get", URL: "https://relay.example/?code=SECRET", Err: &net.DNSError{Err: "SECRET", Name: "SECRET"}}
	got := safeHTTPError(raw).Error()
	if strings.Contains(got, "SECRET") || !strings.Contains(got, "DNS") {
		t.Fatalf("unsafe or unhelpful error: %s", got)
	}
	got = safeHTTPError(errors.New("SECRET")).Error()
	if strings.Contains(got, "SECRET") {
		t.Fatalf("unsafe error: %s", got)
	}
}
