package op

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	opsdk "github.com/1password/onepassword-sdk-go"
	"github.com/stretchr/testify/require"
)

func TestAdapterScheme(t *testing.T) {
	require.Equal(t, []string{"op"}, New(Options{}).Schemes())
}

func TestAdapterReadsWithExplicitToken(t *testing.T) {
	var captured factoryCall
	restoreClientFactory(t, func(
		_ context.Context,
		token, integrationName, integrationVersion string,
	) (client, error) {
		captured = factoryCall{
			token:              token,
			integrationName:    integrationName,
			integrationVersion: integrationVersion,
		}
		return fakeClient{secrets: fakeSecrets{values: map[string]string{
			"op://vault/item/fullchain": "cert",
		}}}, nil
	})

	adapter := New(Options{
		Token:              "direct-value",
		IntegrationName:    "custom",
		IntegrationVersion: "1.2.3",
	})

	body, err := adapter.Read(t.Context(), "op://vault/item/fullchain")
	require.NoError(t, err)
	require.Equal(t, "cert", string(body))
	require.Equal(t, factoryCall{
		token:              "direct-value",
		integrationName:    "custom",
		integrationVersion: "1.2.3",
	}, captured)
}

func TestAdapterReadsTokenFromEnvironmentWithDefaults(t *testing.T) {
	t.Setenv("OP_TEST_VALUE", "env-value")

	var captured factoryCall
	restoreClientFactory(t, func(
		_ context.Context,
		token, integrationName, integrationVersion string,
	) (client, error) {
		captured = factoryCall{
			token:              token,
			integrationName:    integrationName,
			integrationVersion: integrationVersion,
		}
		return fakeClient{secrets: fakeSecrets{values: map[string]string{
			"op://vault/item/privkey": "key",
		}}}, nil
	})

	body, err := New(Options{TokenEnv: "OP_TEST_VALUE"}).Read(t.Context(), "op://vault/item/privkey")
	require.NoError(t, err)
	require.Equal(t, "key", string(body))
	require.Equal(t, factoryCall{
		token:              "env-value",
		integrationName:    DefaultIntegrationName,
		integrationVersion: DefaultIntegrationVersion,
	}, captured)
}

func TestAdapterRejectsMissingEnvironmentToken(t *testing.T) {
	envName := "OP_EMPTY_" + "VALUE"
	unexpectedErr := errors.New("unexpected resolver factory call")
	t.Setenv(envName, "")
	restoreClientFactory(t, func(
		context.Context,
		string,
		string,
		string,
	) (client, error) {
		t.Fatal("resolver factory must not be called")
		return nil, unexpectedErr
	})

	_, err := New(Options{TokenEnv: envName}).Read(t.Context(), "op://vault/item/fullchain")
	require.ErrorContains(t, err, "1password service account token environment variable "+envName+" is empty")
}

func TestAdapterPropagatesFactoryError(t *testing.T) {
	factoryErr := errors.New("factory failed")
	restoreClientFactory(t, func(
		context.Context,
		string,
		string,
		string,
	) (client, error) {
		return nil, factoryErr
	})

	_, err := New(Options{Token: "direct-value"}).Read(t.Context(), "op://vault/item/fullchain")
	require.ErrorIs(t, err, factoryErr)
}

func TestAdapterPropagatesResolveError(t *testing.T) {
	resolveErr := errors.New("resolve failed")
	restoreClientFactory(t, func(
		context.Context,
		string,
		string,
		string,
	) (client, error) {
		return fakeClient{secrets: fakeSecrets{err: resolveErr}}, nil
	})

	_, err := New(Options{Token: "direct-value"}).Read(t.Context(), "op://vault/item/fullchain")
	require.ErrorIs(t, err, resolveErr)
}

func TestAdapterReusesClientAcrossReads(t *testing.T) {
	var calls int
	restoreClientFactory(t, func(
		context.Context,
		string,
		string,
		string,
	) (client, error) {
		calls++
		return fakeClient{secrets: fakeSecrets{values: map[string]string{
			"op://vault/item/fullchain": "cert",
		}}}, nil
	})

	adapter := New(Options{Token: "direct-value"})
	for range 3 {
		body, err := adapter.Read(t.Context(), "op://vault/item/fullchain")
		require.NoError(t, err)
		require.Equal(t, "cert", string(body))
	}
	require.Equal(t, 1, calls)
}

func TestAdapterCachesClientPerToken(t *testing.T) {
	var mu sync.Mutex
	calls := make(map[string]int)
	restoreClientFactory(t, func(
		_ context.Context,
		token, _, _ string,
	) (client, error) {
		mu.Lock()
		calls[token]++
		mu.Unlock()
		return fakeClient{secrets: fakeSecrets{values: map[string]string{
			"op://vault/item/fullchain": "cert",
		}}}, nil
	})

	adapter := New(Options{})
	adapter.Token = "token-a"
	_, err := adapter.Read(t.Context(), "op://vault/item/fullchain")
	require.NoError(t, err)
	adapter.Token = "token-b"
	_, err = adapter.Read(t.Context(), "op://vault/item/fullchain")
	require.NoError(t, err)

	require.Equal(t, map[string]int{"token-a": 1, "token-b": 1}, calls)
}

func TestAdapterConcurrentReadsCreateOneClient(t *testing.T) {
	var calls atomic.Int64
	restoreClientFactory(t, func(
		context.Context,
		string,
		string,
		string,
	) (client, error) {
		calls.Add(1)
		return fakeClient{secrets: fakeSecrets{values: map[string]string{
			"op://vault/item/fullchain": "cert",
		}}}, nil
	})

	adapter := New(Options{Token: "direct-value"})
	const readers = 16
	errs := make(chan error, readers)
	var waitGroup sync.WaitGroup
	for range readers {
		waitGroup.Go(func() {
			body, err := adapter.Read(t.Context(), "op://vault/item/fullchain")
			if err != nil {
				errs <- err
				return
			}
			if string(body) != "cert" {
				errs <- fmt.Errorf("unexpected secret %q", body)
			}
		})
	}
	waitGroup.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.Equal(t, int64(1), calls.Load())
}

type factoryCall struct {
	token              string
	integrationName    string
	integrationVersion string
}

type fakeSecrets struct {
	values map[string]string
	err    error
}

type fakeClient struct {
	secrets opsdk.SecretsAPI
}

func (c fakeClient) Secrets() opsdk.SecretsAPI {
	return c.secrets
}

func (s fakeSecrets) Resolve(_ context.Context, secretReference string) (string, error) {
	if s.err != nil {
		return "", s.err
	}
	return s.values[secretReference], nil
}

func (s fakeSecrets) ResolveAll(context.Context, []string) (opsdk.ResolveAllResponse, error) {
	return opsdk.ResolveAllResponse{}, nil
}

func restoreClientFactory(
	t *testing.T,
	replacement func(context.Context, string, string, string) (client, error),
) {
	t.Helper()

	previous := newClient
	newClient = replacement
	t.Cleanup(func() {
		newClient = previous
	})
}
