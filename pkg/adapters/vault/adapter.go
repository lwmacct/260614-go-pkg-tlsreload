package vault

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	vaultapi "github.com/hashicorp/vault/api"
	locationpkg "github.com/lwmacct/260614-go-pkg-tlsreload/pkg/internal/location"
	"github.com/lwmacct/260614-go-pkg-tlsreload/pkg/internal/material"
	"github.com/lwmacct/260614-go-pkg-tlsreload/pkg/tlsreload"
)

const DefaultTokenEnv = "VAULT_TOKEN" // #nosec G101 -- environment variable name, not a token value.

// Reader is the subset of Vault logical reads used by Adapter.
type Reader interface {
	ReadWithContext(ctx context.Context, path string) (*vaultapi.Secret, error)
	ReadWithDataWithContext(ctx context.Context, path string, data map[string][]string) (*vaultapi.Secret, error)
}

// Adapter reads certificate material from HashiCorp Vault secrets.
type Adapter struct {
	Reader    Reader
	Client    *vaultapi.Client
	Config    *vaultapi.Config
	Address   string
	Token     string
	TokenEnv  string
	Namespace string

	mu     sync.Mutex
	reader Reader
}

// Options configures the Vault adapter.
//
// Configuration precedence:
//   - Reader, when set, is used directly.
//   - Otherwise Client.Logical() is used when Client is set.
//   - Otherwise a client is built from Config (or Vault defaults) with Address override.
//   - Token takes precedence over TokenEnv; TokenEnv defaults to VAULT_TOKEN.
//   - Namespace applies only when the adapter builds the client.
//
// A caller-provided Config is cloned before use, so the adapter never mutates it.
type Options struct {
	Reader    Reader
	Client    *vaultapi.Client
	Config    *vaultapi.Config
	Address   string
	Token     string
	TokenEnv  string
	Namespace string
}

func New(options Options) *Adapter {
	return &Adapter{
		Reader:    options.Reader,
		Client:    options.Client,
		Config:    options.Config,
		Address:   options.Address,
		Token:     options.Token,
		TokenEnv:  options.TokenEnv,
		Namespace: options.Namespace,
	}
}

func (a *Adapter) Schemes() []string {
	return []string{"vault"}
}

func (a *Adapter) Read(ctx context.Context, location string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if a == nil {
		return nil, errors.New("vault adapter is nil")
	}

	parsed, err := parseLocation(location)
	if err != nil {
		return nil, err
	}
	reader, err := a.vaultReader()
	if err != nil {
		return nil, err
	}

	var secret *vaultapi.Secret
	if parsed.version != "" {
		secret, err = reader.ReadWithDataWithContext(ctx, parsed.logicalPath, map[string][]string{
			"version": {parsed.version},
		})
	} else {
		secret, err = reader.ReadWithContext(ctx, parsed.logicalPath)
	}
	if err != nil {
		return nil, fmt.Errorf("read vault secret %q: %w", parsed.logicalPath, err)
	}
	if secret == nil || secret.Data == nil {
		return nil, fmt.Errorf("vault secret %q not found", parsed.logicalPath)
	}

	data := secret.Data
	if parsed.kvVersion == "v2" {
		nested, ok := secret.Data["data"].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("vault kv v2 secret %q has no data object", parsed.logicalPath)
		}
		data = nested
	}
	value, ok := data[parsed.field]
	if !ok {
		return nil, fmt.Errorf("vault secret %q field %q not found", parsed.logicalPath, parsed.field)
	}
	body, err := materialBytes(value)
	if err != nil {
		return nil, fmt.Errorf("read vault secret %q field %q: %w", parsed.logicalPath, parsed.field, err)
	}
	if err := material.Validate(body, "vault"); err != nil {
		return nil, err
	}
	return body, nil
}

func (a *Adapter) vaultReader() (Reader, error) {
	if a.Reader != nil {
		return a.Reader, nil
	}
	if a.Client != nil {
		return a.Client.Logical(), nil
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.reader != nil {
		return a.reader, nil
	}

	cfg := a.Config
	if cfg == nil {
		cfg = vaultapi.DefaultConfig()
		if cfg.Error != nil {
			return nil, fmt.Errorf("load default vault config: %w", cfg.Error)
		}
	} else {
		cfg = cloneConfig(cfg)
	}
	if a.Address != "" {
		cfg.Address = a.Address
	}

	client, err := vaultapi.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("create vault client: %w", err)
	}
	if a.Token != "" {
		client.SetToken(a.Token)
	} else {
		tokenEnv := a.TokenEnv
		if tokenEnv == "" {
			tokenEnv = DefaultTokenEnv
		}
		token := os.Getenv(tokenEnv)
		if token == "" {
			return nil, fmt.Errorf("vault token environment variable %s is empty", tokenEnv)
		}
		client.SetToken(token)
	}
	if a.Namespace != "" {
		client.SetNamespace(a.Namespace)
	}

	a.reader = client.Logical()
	return a.reader, nil
}

// cloneConfig copies the exported configuration fields so Vault's client can
// mutate its own copy without changing the caller's Config or HTTP client.
func cloneConfig(config *vaultapi.Config) *vaultapi.Config {
	cloned := &vaultapi.Config{
		Address:          config.Address,
		AgentAddress:     config.AgentAddress,
		MinRetryWait:     config.MinRetryWait,
		MaxRetryWait:     config.MaxRetryWait,
		MaxRetries:       config.MaxRetries,
		Timeout:          config.Timeout,
		Error:            config.Error,
		Backoff:          config.Backoff,
		CheckRetry:       config.CheckRetry,
		Logger:           config.Logger,
		Limiter:          config.Limiter,
		OutputCurlString: config.OutputCurlString,
		OutputPolicy:     config.OutputPolicy,
		SRVLookup:        config.SRVLookup,
		CloneHeaders:     config.CloneHeaders,
		CloneToken:       config.CloneToken,
		CloneTLSConfig:   config.CloneTLSConfig,
		ReadYourWrites:   config.ReadYourWrites,
		DisableRedirects: config.DisableRedirects,
	}
	if config.HttpClient != nil {
		httpClient := *config.HttpClient
		cloned.HttpClient = &httpClient
	}
	return cloned
}

type parsedLocation struct {
	logicalPath string
	field       string
	kvVersion   string
	version     string
}

func parseLocation(location string) (parsedLocation, error) {
	parsed, scheme, err := locationpkg.Parse(location)
	if err != nil {
		return parsedLocation{}, fmt.Errorf("parse vault location: %w", err)
	}
	if scheme != "vault" {
		return parsedLocation{}, errors.New("vault location scheme must be vault")
	}
	if err := locationpkg.RejectUserinfo(parsed); err != nil {
		return parsedLocation{}, fmt.Errorf("vault location %w", err)
	}
	if parsed.Host == "" {
		return parsedLocation{}, errors.New("vault location mount or path is required")
	}
	if parsed.Fragment != "" {
		return parsedLocation{}, errors.New("vault location fragment is not supported")
	}

	query := parsed.Query()
	for key := range query {
		switch key {
		case "field", "kv", "version":
		default:
			return parsedLocation{}, fmt.Errorf("vault location query parameter %q is not supported", key)
		}
	}
	field := strings.TrimSpace(query.Get("field"))
	if field == "" {
		return parsedLocation{}, errors.New("vault location field query parameter is required")
	}
	kvVersion := strings.TrimSpace(query.Get("kv"))
	switch kvVersion {
	case "", "v1", "v2":
	default:
		return parsedLocation{}, fmt.Errorf("vault location kv value %q is not supported", kvVersion)
	}

	secretPath, err := locationpkg.CleanRelativePath(parsed.EscapedPath(), "vault location secret path")
	if err != nil {
		return parsedLocation{}, err
	}
	logicalPath := parsed.Host + "/" + secretPath
	if kvVersion == "v2" {
		logicalPath = parsed.Host + "/data/" + secretPath
	}

	return parsedLocation{
		logicalPath: logicalPath,
		field:       field,
		kvVersion:   kvVersion,
		version:     strings.TrimSpace(query.Get("version")),
	}, nil
}

func materialBytes(value any) ([]byte, error) {
	switch typed := value.(type) {
	case string:
		return []byte(typed), nil
	case []byte:
		return append([]byte(nil), typed...), nil
	case fmt.Stringer:
		return []byte(typed.String()), nil
	default:
		return nil, fmt.Errorf("unsupported value type %T", value)
	}
}

var _ tlsreload.Adapter = (*Adapter)(nil)
