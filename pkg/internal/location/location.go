// Package location provides shared parsing and validation for TLS material locations.
package location

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"
)

// Parse parses a TLS material location and returns the URL and its normalized
// lowercase scheme. The returned error is the raw url.Parse error so callers
// can add their own context.
func Parse(raw string) (*url.URL, string, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, "", err
	}
	return parsed, strings.ToLower(parsed.Scheme), nil
}

// Scheme returns the normalized scheme of a location, or an empty string when
// the location cannot be parsed.
func Scheme(raw string) string {
	_, scheme, err := Parse(raw)
	if err != nil {
		return ""
	}
	return scheme
}

// RejectUserinfo rejects locations that embed credentials.
func RejectUserinfo(parsed *url.URL) error {
	if parsed.User != nil {
		return errors.New("userinfo is not supported")
	}
	return nil
}

// CleanRelativePath validates a slash-separated path and returns its cleaned
// form. label is used in error messages, for example "vault location secret path".
func CleanRelativePath(value, label string) (string, error) {
	trimmed := strings.Trim(value, "/")
	if trimmed == "" {
		return "", fmt.Errorf("%s is required", label)
	}
	unescaped, err := url.PathUnescape(trimmed)
	if err != nil {
		return "", fmt.Errorf("parse %s: %w", label, err)
	}
	for segment := range strings.SplitSeq(unescaped, "/") {
		switch segment {
		case "", ".", "..":
			return "", fmt.Errorf("%s %q is not safe", label, value)
		}
	}
	cleaned := path.Clean(unescaped)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("%s %q is not safe", label, value)
	}
	return cleaned, nil
}
