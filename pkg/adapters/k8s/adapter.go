// Package k8s reads certificate material from Kubernetes Secrets.
package k8s

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	stdhttp "net/http"
	"os"
	"strings"
	"time"

	"github.com/lwmacct/260614-go-pkg-tlsreload/pkg/internal/location"
	"github.com/lwmacct/260614-go-pkg-tlsreload/pkg/internal/material"
)

const (
	DefaultAPIServer = "https://kubernetes.default.svc"
	DefaultTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	DefaultCAFile    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	DefaultTimeout   = 30 * time.Second
)

// Adapter reads certificate material from Kubernetes Secrets.
type Adapter struct {
	APIServer string
	Token     string
	TokenFile string
	CAFile    string
	Client    *stdhttp.Client
	// Timeout bounds each request. Zero selects DefaultTimeout; a negative value disables it.
	Timeout time.Duration
}

type Options struct {
	APIServer string
	Token     string
	TokenFile string
	CAFile    string
	Client    *stdhttp.Client
	Timeout   time.Duration
}

func New(options Options) Adapter {
	return Adapter(options)
}

func (Adapter) Schemes() []string {
	return []string{"k8s"}
}

func (a Adapter) Read(ctx context.Context, location string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	namespace, name, field, err := parseLocation(location)
	if err != nil {
		return nil, err
	}
	token, err := a.serviceAccountToken()
	if err != nil {
		return nil, err
	}
	client, err := a.httpClient()
	if err != nil {
		return nil, err
	}
	if a.Client == nil {
		defer client.CloseIdleConnections()
	}

	timeout := a.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	endpoint := fmt.Sprintf(
		"%s/api/v1/namespaces/%s/secrets/%s",
		strings.TrimRight(a.apiServer(), "/"),
		namespace,
		name,
	)
	request, err := stdhttp.NewRequestWithContext(ctx, stdhttp.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")

	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("get k8s secret %q/%q: %w", namespace, name, err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < stdhttp.StatusOK || response.StatusCode >= stdhttp.StatusMultipleChoices {
		return nil, fmt.Errorf("get k8s secret %q/%q returned %s", namespace, name, response.Status)
	}

	var payload struct {
		Data map[string]string `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, material.MaxBytes+1)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("decode k8s secret %q/%q: %w", namespace, name, err)
	}
	encoded, ok := payload.Data[field]
	if !ok {
		return nil, fmt.Errorf("k8s secret %q/%q field %q not found", namespace, name, field)
	}
	body, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode k8s secret %q/%q field %q: %w", namespace, name, field, err)
	}
	if err := material.Validate(body, "k8s"); err != nil {
		return nil, err
	}
	return body, nil
}

func (a Adapter) serviceAccountToken() (string, error) {
	if a.Token != "" {
		return a.Token, nil
	}
	tokenFile := a.TokenFile
	if tokenFile == "" {
		tokenFile = DefaultTokenFile
	}
	body, err := os.ReadFile(tokenFile)
	if err != nil {
		return "", fmt.Errorf("read k8s service account token: %w", err)
	}
	token := strings.TrimSpace(string(body))
	if token == "" {
		return "", errors.New("k8s service account token is empty")
	}
	return token, nil
}

func (a Adapter) httpClient() (*stdhttp.Client, error) {
	if a.Client != nil {
		return a.Client, nil
	}
	caFile := a.CAFile
	if caFile == "" {
		caFile = DefaultCAFile
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read k8s service account CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("k8s service account CA contains no certificates")
	}
	return &stdhttp.Client{
		Transport: &stdhttp.Transport{
			TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			ForceAttemptHTTP2: true,
		},
	}, nil
}

func (a Adapter) apiServer() string {
	if a.APIServer != "" {
		return a.APIServer
	}
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := os.Getenv("KUBERNETES_SERVICE_PORT")
	if host != "" && port != "" {
		return "https://" + net.JoinHostPort(host, port)
	}
	return DefaultAPIServer
}

func parseLocation(raw string) (namespace, name, field string, err error) {
	parsed, scheme, err := location.Parse(raw)
	if err != nil {
		return "", "", "", fmt.Errorf("parse k8s location: %w", err)
	}
	if scheme != "k8s" {
		return "", "", "", errors.New("k8s location scheme must be k8s")
	}
	if err := location.RejectUserinfo(parsed); err != nil {
		return "", "", "", fmt.Errorf("k8s location %w", err)
	}
	if parsed.Host == "" {
		return "", "", "", errors.New("k8s location namespace is required")
	}
	if parsed.Port() != "" {
		return "", "", "", errors.New("k8s location namespace must not contain a port")
	}
	if parsed.Fragment != "" {
		return "", "", "", errors.New("k8s location fragment is not supported")
	}
	query := parsed.Query()
	for key := range query {
		return "", "", "", fmt.Errorf("k8s location query parameter %q is not supported", key)
	}

	secretPath, err := location.CleanRelativePath(parsed.EscapedPath(), "k8s location secret path")
	if err != nil {
		return "", "", "", err
	}
	name, field, found := strings.Cut(secretPath, "/")
	if !found || name == "" || field == "" || strings.Contains(field, "/") {
		return "", "", "", errors.New("k8s location must be k8s://namespace/secret-name/field")
	}
	return parsed.Hostname(), name, field, nil
}
