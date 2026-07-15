package tlsreload

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestConfigValidate(t *testing.T) {
	valid := Config{
		DefaultCertificate: "default",
		Certificates: []CertificateSource{
			{ID: "default", Certificate: "cert.pem", PrivateKey: "key.pem"},
		},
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

func TestNewUsesDefaultsAndNormalizesSources(t *testing.T) {
	disableFSWatcher(t)
	dir := t.TempDir()
	certFile := filepath.Join(dir, "fullchain.pem")
	keyFile := filepath.Join(dir, "privkey.pem")
	certPEM, keyPEM := mustGenerateTLSPair(t, "default", "default.example.com")
	require.NoError(t, os.WriteFile(certFile, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyFile, keyPEM, 0o600))

	store, err := New(t.Context(), Config{
		DefaultCertificate: " default ",
		Certificates: []CertificateSource{
			{
				ID:          " default ",
				Certificate: " " + certFile + " ",
				PrivateKey:  " " + keyFile + " ",
			},
		},
	}, Options{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })

	require.Equal(t, defaultPollInterval, store.pollInterval)
	require.Equal(t, defaultRetryInterval, store.retryInterval)
	require.InDelta(t, defaultPollJitter, store.pollJitterRatio, 0)
	require.Equal(t, certFile, store.entries["default"].source.Certificate)
	require.Equal(t, keyFile, store.entries["default"].source.PrivateKey)
	require.NotEmpty(t, store.Status()[0].Version)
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
	}, Options{})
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
	}, Options{})
	require.ErrorContains(t, err, `certificate "legacy" has no DNS subject alternative names`)
}

func TestNewCanDisableDefaultAdapters(t *testing.T) {
	certFile, keyFile := writeTLSFiles(t, "default", []string{"default.example.com"})

	_, err := New(t.Context(), Config{
		DefaultCertificate: "default",
		Certificates: []CertificateSource{
			{ID: "default", Certificate: certFile, PrivateKey: keyFile},
		},
	}, Options{DisableDefaultAdapters: true})
	require.ErrorContains(t, err, `unsupported tls material scheme ""`)
}

func TestNewRejectsInvalidPollJitter(t *testing.T) {
	certFile, keyFile := writeTLSFiles(t, "default", []string{"default.example.com"})
	for _, value := range []float64{-0.1, 1} {
		_, err := New(t.Context(), Config{
			DefaultCertificate: "default",
			Certificates: []CertificateSource{
				{ID: "default", Certificate: certFile, PrivateKey: keyFile},
			},
		}, Options{PollJitterRatio: value})
		require.Error(t, err)
	}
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
