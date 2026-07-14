package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
)

// InstanceFingerprint holds version and release signals detected from the target.
type InstanceFingerprint struct {
	Version  string   `json:"version,omitempty"`
	Release  string   `json:"release,omitempty"`
	BuildTag string   `json:"build_tag,omitempty"`
	Signals  []string `json:"signals"`
}

var buildTagPattern = regexp.MustCompile(`(?i)build[_ ]?tag[>:\s"=]+([a-zA-Z0-9._-]+)`)
var versionPattern = regexp.MustCompile(`(?i)(?:glide|version)[>:\s"=]+([a-zA-Z0-9._-]+)`)

// ServiceNow release names mapped from known build tag prefixes.
var releaseNames = map[string]string{
	"tokyo":      "Tokyo",
	"utah":       "Utah",
	"vancouver":  "Vancouver",
	"washington": "Washington DC",
	"xanadu":     "Xanadu",
	"yokohama":   "Yokohama",
	"zurich":     "Zurich",
}

// Fingerprint detects the ServiceNow instance version from response signals.
func FingerprintInstance(ctx context.Context, session *Session, client *http.Client, statsDo bool) *InstanceFingerprint {
	fp := &InstanceFingerprint{}

	// Signal 1: stats.do build tag (most reliable if accessible).
	if statsDo {
		if tag, release := fingerprintFromStatsDo(ctx, session.Target, client); tag != "" {
			fp.BuildTag = tag
			fp.Signals = append(fp.Signals, "stats.do:build_tag="+tag)
			if release != "" {
				fp.Release = release
			}
		}
	}

	// Signal 2: Response headers from login.do (already fetched during bootstrap).
	if headers := fingerprintFromHeaders(ctx, session.Target, client); len(headers) > 0 {
		fp.Signals = append(fp.Signals, headers...)
	}

	// Signal 3: Infer release from build tag if not yet set.
	if fp.Release == "" && fp.BuildTag != "" {
		fp.Release = inferRelease(fp.BuildTag)
	}

	// Compose version string.
	if fp.Release != "" {
		fp.Version = fp.Release
		if fp.BuildTag != "" {
			fp.Version = fp.Release + " (" + fp.BuildTag + ")"
		}
	}

	return fp
}

func fingerprintFromStatsDo(ctx context.Context, target string, client *http.Client) (buildTag, release string) {
	u := fmt.Sprintf("https://%s/stats.do", target)
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return "", ""
	}
	setHeaders(req)

	resp, err := client.Do(req)
	if err != nil {
		return "", ""
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return "", ""
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return "", ""
	}

	text := string(body)

	if match := buildTagPattern.FindStringSubmatch(text); len(match) > 1 {
		buildTag = match[1]
		release = inferRelease(buildTag)
	}
	if match := versionPattern.FindStringSubmatch(text); len(match) > 1 && buildTag == "" {
		buildTag = match[1]
		release = inferRelease(buildTag)
	}

	return buildTag, release
}

func fingerprintFromHeaders(ctx context.Context, target string, client *http.Client) []string {
	u := fmt.Sprintf("https://%s/login.do", target)
	req, err := http.NewRequestWithContext(ctx, "HEAD", u, nil)
	if err != nil {
		return nil
	}
	setHeaders(req)

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	resp.Body.Close()

	var signals []string

	// Server header.
	if server := resp.Header.Get("Server"); server != "" {
		signals = append(signals, "header:server="+server)
	}

	// X-Is-Logged-In present on some versions.
	if v := resp.Header.Get("X-Is-Logged-In"); v != "" {
		signals = append(signals, "header:x-is-logged-in="+v)
	}

	// Strict-Transport-Security presence.
	if v := resp.Header.Get("Strict-Transport-Security"); v != "" {
		signals = append(signals, "header:hsts=present")
	}

	// Cookie names can indicate version.
	for _, cookie := range resp.Cookies() {
		name := strings.ToLower(cookie.Name)
		if strings.HasPrefix(name, "glide_") || name == "bn" {
			signals = append(signals, "cookie:"+cookie.Name)
		}
	}

	return signals
}

func inferRelease(tag string) string {
	lower := strings.ToLower(tag)
	for prefix, release := range releaseNames {
		if strings.Contains(lower, prefix) {
			return release
		}
	}
	return ""
}
