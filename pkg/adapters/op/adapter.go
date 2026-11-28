package op

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"

	opsdk "github.com/1password/onepassword-sdk-go"
	"github.com/lwmacct/260614-go-pkg-tlsreload/pkg/tlsreload"
)

const (
	DefaultTokenEnv           = "OP_SERVICE_ACCOUNT_TOKEN" // #nosec G101 -- environment variable name, not a token value.
	DefaultIntegrationName    = "tlsreload"
	DefaultIntegrationVersion = "0"
)

// client is the subset of the 1Password SDK client used by Adapter. The cached
// value keeps the SDK client alive so its finalizer does not release the shared
// core client ID while cached secrets are still in use.
type client interface {
	Secrets() opsdk.SecretsAPI
}

// clientFactoryMu serializes SDK client creation because the SDK's shared core
// initialization is not safe for concurrent use before its first client exists.
var clientFactoryMu sync.Mutex

var newClient = func(
	ctx context.Context,
	token, integrationName, integrationVersion string,
) (client, error) {
	clientFactoryMu.Lock()
	defer clientFactoryMu.Unlock()
	created, err := opsdk.NewClient(
		ctx,
		opsdk.WithServiceAccountToken(token),
		opsdk.WithIntegrationInfo(integrationName, integrationVersion),
	)
	if err != nil {
		return nil, err
	}
	return created, nil
}

// Adapter reads op:// secret references through a 1Password service account.
type Adapter struct {
	Token              string
	TokenEnv           string
	IntegrationName    string
	IntegrationVersion string

	mu      sync.Mutex
	clients map[clientKey]client
}

type clientKey struct {
	token              string
	integrationName    string
	integrationVersion string
}

func New(options Options) *Adapter {
	return &Adapter{
		Token:              options.Token,
		TokenEnv:           options.TokenEnv,
		IntegrationName:    options.IntegrationName,
		IntegrationVersion: options.IntegrationVersion,
	}
}

type Options struct {
	Token              string
	TokenEnv           string
	IntegrationName    string
	IntegrationVersion string
}

func (a *Adapter) Schemes() []string {
	return []string{"op"}
}

func (a *Adapter) Read(ctx context.Context, location string) ([]byte, error) {
	if a == nil {
		return nil, errors.New("1password adapter is nil")
	}
	token := a.Token
	if token == "" {
		tokenEnv := a.TokenEnv
		if tokenEnv == "" {
			tokenEnv = DefaultTokenEnv
		}
		token = os.Getenv(tokenEnv)
		if token == "" {
			return nil, fmt.Errorf("1password service account token environment variable %s is empty", tokenEnv)
		}
	}

	integrationName := a.IntegrationName
	if integrationName == "" {
		integrationName = DefaultIntegrationName
	}
	integrationVersion := a.IntegrationVersion
	if integrationVersion == "" {
		integrationVersion = DefaultIntegrationVersion
	}

	client, err := a.resolveClient(ctx, token, integrationName, integrationVersion)
	if err != nil {
		return nil, err
	}
	secret, err := client.Secrets().Resolve(ctx, location)
	if err != nil {
		return nil, err
	}
	return []byte(secret), nil
}

func (a *Adapter) resolveClient(
	ctx context.Context,
	token, integrationName, integrationVersion string,
) (client, error) {
	key := clientKey{
		token:              token,
		integrationName:    integrationName,
		integrationVersion: integrationVersion,
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if cached, ok := a.clients[key]; ok {
		return cached, nil
	}

	created, err := newClient(ctx, token, integrationName, integrationVersion)
	if err != nil {
		return nil, err
	}
	if a.clients == nil {
		a.clients = make(map[clientKey]client)
	}
	a.clients[key] = created
	return created, nil
}

var _ tlsreload.Adapter = (*Adapter)(nil)
