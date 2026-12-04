package oauthclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
)

type HTTPStatusError struct {
	StatusCode int
}

func (e *HTTPStatusError) Error() string {
	if e == nil {
		return "OAuth endpoint returned an HTTP error"
	}
	return fmt.Sprintf("OAuth endpoint returned %d %s", e.StatusCode, http.StatusText(e.StatusCode))
}

func IsHTTPStatus(err error, status int) bool {
	var target *HTTPStatusError
	return errors.As(err, &target) && target.StatusCode == status
}

func getJSON(ctx context.Context, client *http.Client, target string, out any) error {
	if ctx == nil {
		ctx = context.Background()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return safeHTTPError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return &HTTPStatusError{StatusCode: resp.StatusCode}
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

func postJSON(ctx context.Context, client *http.Client, target string, body any, out any) error {
	if ctx == nil {
		ctx = context.Background()
	}
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(string(data)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return doJSON(client, req, out)
}

func postForm(ctx context.Context, client *http.Client, target string, form url.Values) error {
	if ctx == nil {
		ctx = context.Background()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return safeHTTPError(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode/100 != 2 {
		return &HTTPStatusError{StatusCode: resp.StatusCode}
	}
	return nil
}

func postFormJSON(ctx context.Context, client *http.Client, target string, form url.Values, out any) error {
	if ctx == nil {
		ctx = context.Background()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return doJSON(client, req, out)
}

func doJSON(client *http.Client, req *http.Request, out any) error {
	resp, err := client.Do(req)
	if err != nil {
		return safeHTTPError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		// Error bodies are controlled by the remote endpoint and may echo the
		// OAuth request. Never include them in an error that can reach CLI logs:
		// token, authorization-code, PKCE, and other credential fields are sent
		// in the request body.
		return &HTTPStatusError{StatusCode: resp.StatusCode}
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

func safeHTTPError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	// Do not include raw errors: URLs can contain authorization codes, and
	// remote/proxy errors can echo secrets. Report only safe categories.
	var dns *net.DNSError
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var certificate x509.CertificateInvalidError
	var tlsHeader tls.RecordHeaderError
	var network net.Error
	detail := "network or proxy failure; check Relay connectivity"
	switch {
	case errors.As(err, &dns):
		detail = "DNS lookup failed; check DNS and proxy settings"
	case errors.As(err, &authority), errors.As(err, &hostname), errors.As(err, &certificate), errors.As(err, &tlsHeader):
		detail = "TLS certificate or handshake failed; check trust, clock and proxy"
	case errors.Is(err, syscall.ECONNREFUSED):
		detail = "connection refused; check Relay and proxy availability"
	case errors.As(err, &network) && network.Timeout():
		detail = "network timeout; check Relay connectivity and proxy"
	}
	return fmt.Errorf("OAuth HTTP request failed: %s", detail)
}
