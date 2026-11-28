package tlsreload

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"

	locationpkg "github.com/lwmacct/260614-go-pkg-tlsreload/pkg/internal/location"
	"github.com/lwmacct/260614-go-pkg-tlsreload/pkg/internal/material"
)

type loaderOptions struct {
	adapters map[string]Adapter
}

func readTLSLocations(ctx context.Context, certLocation, keyLocation string, options loaderOptions) ([]byte, []byte, error) {
	certPEM, err := readTLSLocation(ctx, certLocation, options)
	if err != nil {
		return nil, nil, fmt.Errorf("read tls certificate: %w", err)
	}
	keyPEM, err := readTLSLocation(ctx, keyLocation, options)
	if err != nil {
		return nil, nil, fmt.Errorf("read tls private key: %w", err)
	}
	return certPEM, keyPEM, nil
}

func readTLSLocation(ctx context.Context, location string, options loaderOptions) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	scheme := locationpkg.Scheme(location)
	adapter := options.adapters[scheme]
	if adapter == nil {
		return nil, fmt.Errorf("unsupported tls material scheme %q", scheme)
	}
	body, err := adapter.Read(ctx, location)
	if err != nil {
		return nil, err
	}
	source := scheme
	if source == "" {
		source = "file"
	}
	if err := material.Validate(body, source); err != nil {
		return nil, err
	}
	return body, nil
}

func normalizeTLSLocation(value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", nil
	}

	parsed, scheme, err := locationpkg.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("parse tls material location: %w", err)
	}
	switch scheme {
	case "":
		return filepath.Clean(trimmed), nil
	case "file":
		if parsed.Host != "" && parsed.Host != "localhost" {
			return "", fmt.Errorf("tls file uri host %q is not supported", parsed.Host)
		}
		if parsed.Path == "" {
			return "", errors.New("tls file uri path is required")
		}
		return parsed.String(), nil
	case "http", "https":
		return trimmed, nil
	default:
		return trimmed, nil
	}
}

func redactLocation(location string) string {
	parsed, scheme, err := locationpkg.Parse(location)
	if err != nil || scheme == "" || parsed.User == nil {
		return location
	}
	redacted := *parsed
	redacted.User = url.UserPassword(parsed.User.Username(), "xxxxx")
	return redacted.String()
}
