package tlsreload

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lwmacct/260614-go-pkg-tlsreload/pkg/internal/material"
	"github.com/stretchr/testify/require"
)

func TestConfigValidate(t *testing.T) {
	valid := DefaultConfig()
	valid.DefaultCertificate = "default"
	valid.Certificates = []CertificateSource{
		{ID: "default", Certificate: "cert.pem", PrivateKey: "key.pem"},
	}
	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{name: "valid"},
		{
			name: "missing certificates",
			mutate: func(config *Config) {
				config.Certificates = nil
			},
			wantErr: "sources are required",
		},
		{
			name: "missing default",
			mutate: func(config *Config) {
				config.DefaultCertificate = ""
			},
			wantErr: "default certificate is required",
		},
		{
			name: "unknown default",
			mutate: func(config *Config) {
				config.DefaultCertificate = "unknown"
			},
			wantErr: "is not configured",
		},
		{
			name: "duplicate id",
			mutate: func(config *Config) {
				config.Certificates = append(config.Certificates, config.Certificates[0])
			},
			wantErr: "configured more than once",
		},
		{
			name: "missing id",
			mutate: func(config *Config) {
				config.Certificates[0].ID = ""
			},
			wantErr: "id is required",
		},
		{
			name: "missing certificate",
			mutate: func(config *Config) {
				config.Certificates[0].Certificate = ""
			},
			wantErr: "certificate is required",
		},
		{
			name: "missing private key",
			mutate: func(config *Config) {
				config.Certificates[0].PrivateKey = ""
			},
			wantErr: "private key is required",
		},
		{
			name: "negative poll interval",
			mutate: func(config *Config) {
				config.PollInterval = -time.Second
			},
			wantErr: "poll interval",
		},
		{
			name: "negative retry interval",
			mutate: func(config *Config) {
				config.RetryInterval = -time.Second
			},
			wantErr: "retry interval",
		},
		{
			name: "negative poll jitter",
			mutate: func(config *Config) {
				config.PollJitterRatio = -0.1
			},
			wantErr: "poll jitter ratio",
		},
		{
			name: "poll jitter at upper bound",
			mutate: func(config *Config) {
				config.PollJitterRatio = 1
			},
			wantErr: "poll jitter ratio",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := valid
			config.Certificates = append([]CertificateSource(nil), valid.Certificates...)
			if test.mutate != nil {
				test.mutate(&config)
			}
			err := config.Validate()
			if test.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, test.wantErr)
		})
	}
}

func TestDefaultConfigAndJSONOverrides(t *testing.T) {
	config := DefaultConfig()
	require.False(t, config.Enabled)
	require.Equal(t, defaultPollInterval, config.PollInterval)
	require.Equal(t, defaultRetryInterval, config.RetryInterval)
	require.InDelta(t, defaultPollJitter, config.PollJitterRatio, 0)
	require.Equal(t, defaultReloadTimeout, config.ReloadTimeout)

	payload := []byte(`{
		"enabled": true,
		"default-certificate": "main",
		"poll-interval": 1000000000,
		"certificates": [{
			"id": "main",
			"certificate": "cert.pem",
			"private-key": "key.pem"
		}]
	}`)
	require.NoError(t, json.Unmarshal(payload, &config))
	require.NoError(t, config.Validate())
	require.True(t, config.Enabled)
	require.Equal(t, time.Second, config.PollInterval)
	require.Equal(t, defaultRetryInterval, config.RetryInterval)
	require.InDelta(t, defaultPollJitter, config.PollJitterRatio, 0)
	require.Equal(t, defaultReloadTimeout, config.ReloadTimeout)
}

func TestConfigStructTagsOnlyExposeJSONAndDescription(t *testing.T) {
	for _, structure := range []reflect.Type{
		reflect.TypeFor[CertificateSource](),
		reflect.TypeFor[Config](),
	} {
		for field := range structure.Fields() {
			jsonTag := field.Tag.Get("json")
			require.NotEmpty(t, jsonTag, "%s.%s is missing json tag", structure.Name(), field.Name)
			require.NotContains(t, strings.Split(jsonTag, ",")[0], "_", "%s.%s must use a kebab-case JSON key", structure.Name(), field.Name)
			require.NotEmpty(t, field.Tag.Get("desc"), "%s.%s is missing desc tag", structure.Name(), field.Name)
			forbiddenTags := []string{"yaml:", "toml:", "mapstructure:"}
			for _, forbidden := range forbiddenTags {
				require.NotContains(t, string(field.Tag), forbidden, "%s.%s contains forbidden tag", structure.Name(), field.Name)
			}
		}
	}
}

func TestNewUsesDefaultConfigAndNormalizesSources(t *testing.T) {
	disableFSWatcher(t)
	dir := t.TempDir()
	certFile := filepath.Join(dir, "fullchain.pem")
	keyFile := filepath.Join(dir, "privkey.pem")
	certPEM, keyPEM := mustGenerateTLSPair(t, "default", "default.example.com")
	require.NoError(t, os.WriteFile(certFile, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyFile, keyPEM, 0o600))

	config := DefaultConfig()
	config.DefaultCertificate = " default "
	config.Certificates = []CertificateSource{
		{
			ID:          " default ",
			Certificate: " " + certFile + " ",
			PrivateKey:  " " + keyFile + " ",
		},
	}
	store, err := New(t.Context(), config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })

	require.Equal(t, defaultPollInterval, store.pollInterval)
	require.Equal(t, defaultRetryInterval, store.retryInterval)
	require.InDelta(t, defaultPollJitter, store.pollJitterRatio, 0)
	require.Equal(t, certFile, store.entries["default"].source.Certificate)
	require.Equal(t, keyFile, store.entries["default"].source.PrivateKey)
	require.NotEmpty(t, store.Status()[0].Version)

	config.Certificates[0].Certificate = "changed.pem"
	require.Equal(t, certFile, store.entries["default"].source.Certificate)
}

func TestNewRequiresEveryCertificateToLoad(t *testing.T) {
	disableFSWatcher(t)
	certFile, keyFile := writeTLSFiles(t, "default", []string{"default.example.com"})

	_, err := New(t.Context(), Config{
		DefaultCertificate: "default",
		Certificates: []CertificateSource{
			{ID: "default", Certificate: certFile, PrivateKey: keyFile},
			{ID: "missing", Certificate: "missing-cert.pem", PrivateKey: "missing-key.pem"},
		},
	})
	require.ErrorContains(t, err, `load tls certificate "missing"`)
}

func TestNewRejectsNonDefaultCertificateWithoutDNSSANs(t *testing.T) {
	disableFSWatcher(t)
	defaultCert, defaultKey := writeTLSFiles(t, "default", []string{"default.example.com"})
	legacyCert, legacyKey := writeTLSFiles(t, "legacy-common-name", nil)

	_, err := New(t.Context(), Config{
		DefaultCertificate: "default",
		Certificates: []CertificateSource{
			{ID: "default", Certificate: defaultCert, PrivateKey: defaultKey},
			{ID: "legacy", Certificate: legacyCert, PrivateKey: legacyKey},
		},
	})
	require.ErrorContains(t, err, `certificate "legacy" has no DNS subject alternative names`)
}

func TestNewCanDisableDefaultAdapters(t *testing.T) {
	certFile, keyFile := writeTLSFiles(t, "default", []string{"default.example.com"})

	_, err := New(t.Context(), Config{
		DefaultCertificate: "default",
		Certificates: []CertificateSource{
			{ID: "default", Certificate: certFile, PrivateKey: keyFile},
		},
	}, WithoutDefaultAdapters())
	require.ErrorContains(t, err, `unsupported tls material scheme ""`)
}

func TestEffectiveAdaptersIncludesZeroDependencyDefaults(t *testing.T) {
	adapters := effectiveAdapters(Config{}, storeOptions{})
	schemes := make(map[string]struct{})
	for _, adapter := range adapters {
		for _, scheme := range adapter.Schemes() {
			schemes[scheme] = struct{}{}
		}
	}
	for _, scheme := range []string{"", "file", "http", "https", "exec", "k8s"} {
		_, ok := schemes[scheme]
		require.True(t, ok, "missing default scheme %q", scheme)
	}
}

func TestEffectiveAdaptersLetsProvidedAdapterOverrideDefault(t *testing.T) {
	user := schemeAdapter{schemes: []string{"exec"}}
	adapters := effectiveAdapters(Config{}, storeOptions{adapters: []Adapter{user}})
	counts := make(map[string]int)
	for _, adapter := range adapters {
		for _, scheme := range adapter.Schemes() {
			counts[scheme]++
		}
	}
	require.Equal(t, 1, counts["exec"])
	require.Equal(t, 1, counts["k8s"])
	require.Equal(t, 1, counts["file"])
	require.Equal(t, 1, counts["http"])
	require.Equal(t, 1, counts["https"])
}

func TestNewRejectsTypedNilAdapter(t *testing.T) {
	var adapter *nilAdapter
	_, err := New(t.Context(), Config{
		DefaultCertificate: "default",
		Certificates: []CertificateSource{
			{ID: "default", Certificate: "cert.pem", PrivateKey: "key.pem"},
		},
	}, WithAdapters(adapter), WithoutDefaultAdapters())
	require.ErrorContains(t, err, "tls adapter must not be nil")
}

func TestNewRejectsInvalidPollJitter(t *testing.T) {
	certFile, keyFile := writeTLSFiles(t, "default", []string{"default.example.com"})
	for _, value := range []float64{-0.1, 1} {
		config := Config{
			DefaultCertificate: "default",
			PollJitterRatio:    value,
			Certificates: []CertificateSource{
				{ID: "default", Certificate: certFile, PrivateKey: keyFile},
			},
		}
		_, err := New(t.Context(), config)
		require.Error(t, err)
	}
}

func TestNewRejectsNegativeReloadTimeout(t *testing.T) {
	certFile, keyFile := writeTLSFiles(t, "default", []string{"default.example.com"})
	config := Config{
		DefaultCertificate: "default",
		ReloadTimeout:      -time.Second,
		Certificates: []CertificateSource{
			{ID: "default", Certificate: certFile, PrivateKey: keyFile},
		},
	}

	_, err := New(t.Context(), config)
	require.ErrorContains(t, err, "reload timeout must not be negative")
}

func TestNewAppliesReloadTimeout(t *testing.T) {
	certPEM, keyPEM := mustGenerateTLSPair(t, "default", "default.example.com")
	adapter := &timeoutAdapter{certPEM: certPEM, keyPEM: keyPEM, delay: time.Second}
	adapter.slow.Store(true)
	config := Config{
		DefaultCertificate: "default",
		ReloadTimeout:      20 * time.Millisecond,
		Certificates: []CertificateSource{
			{ID: "default", Certificate: "timeout://cert", PrivateKey: "timeout://key"},
		},
	}

	_, err := New(t.Context(), config, WithoutDefaultAdapters(), WithAdapters(adapter))
	require.ErrorContains(t, err, "context deadline exceeded")
}

func TestReloadAppliesReloadTimeout(t *testing.T) {
	certPEM, keyPEM := mustGenerateTLSPair(t, "default", "default.example.com")
	adapter := &timeoutAdapter{certPEM: certPEM, keyPEM: keyPEM, delay: time.Second}
	config := Config{
		DefaultCertificate: "default",
		ReloadTimeout:      20 * time.Millisecond,
		Certificates: []CertificateSource{
			{ID: "default", Certificate: "timeout://cert", PrivateKey: "timeout://key"},
		},
	}
	store, err := New(t.Context(), config, WithoutDefaultAdapters(), WithAdapters(adapter))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })

	adapter.slow.Store(true)
	err = store.Reload(t.Context())
	require.ErrorContains(t, err, "context deadline exceeded")
	require.Equal(t, tlsMaterialVersion(certPEM, keyPEM), store.Status()[0].Version)
}

func TestNewIgnoresEnabledAndAppliesOptionsInOrder(t *testing.T) {
	disableFSWatcher(t)
	certFile, keyFile := writeTLSFiles(t, "default", []string{"default.example.com"})
	config := Config{
		Enabled:            false,
		DefaultCertificate: "default",
		Certificates: []CertificateSource{
			{ID: "default", Certificate: certFile, PrivateKey: keyFile},
		},
	}
	first := slog.New(slog.DiscardHandler)
	second := slog.New(slog.DiscardHandler)
	store, err := New(t.Context(), config, WithLogger(first), WithLogger(second))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	require.Same(t, second, store.logger)
}

func TestNewRejectsNilOption(t *testing.T) {
	_, err := New(t.Context(), Config{}, nil)
	require.ErrorContains(t, err, "tls option 0 is nil")
}

func TestNewRejectsOversizedAdapterMaterial(t *testing.T) {
	_, err := New(t.Context(), Config{
		DefaultCertificate: "default",
		Certificates: []CertificateSource{
			{ID: "default", Certificate: "oversized://cert", PrivateKey: "oversized://key"},
		},
	}, WithoutDefaultAdapters(), WithAdapters(oversizedAdapter{}))
	require.ErrorContains(t, err, "oversized tls material source exceeds")
}

func TestJitteredPollInterval(t *testing.T) {
	store := &Store{
		pollInterval:    5 * time.Minute,
		pollJitterRatio: 0.10,
	}
	for range 100 {
		interval := store.jitteredPollInterval()
		require.GreaterOrEqual(t, interval, 270*time.Second)
		require.LessOrEqual(t, interval, 5*time.Minute)
	}
}

type nilAdapter struct{}

func (*nilAdapter) Schemes() []string { return nil }

func (*nilAdapter) Read(context.Context, string) ([]byte, error) { return nil, nil }

type oversizedAdapter struct{}

func (oversizedAdapter) Schemes() []string { return []string{"oversized"} }

func (oversizedAdapter) Read(context.Context, string) ([]byte, error) {
	return make([]byte, material.MaxBytes+1), nil
}

type schemeAdapter struct {
	schemes []string
}

func (a schemeAdapter) Schemes() []string { return a.schemes }

func (schemeAdapter) Read(context.Context, string) ([]byte, error) { return nil, nil }

type timeoutAdapter struct {
	certPEM []byte
	keyPEM  []byte
	delay   time.Duration
	slow    atomic.Bool
}

func (a *timeoutAdapter) Schemes() []string { return []string{"timeout"} }

func (a *timeoutAdapter) Read(ctx context.Context, location string) ([]byte, error) {
	if a.slow.Load() {
		select {
		case <-time.After(a.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if strings.HasSuffix(location, "key") {
		return a.keyPEM, nil
	}
	return a.certPEM, nil
}
