package k8s

import (
	"encoding/base64"
	stdhttp "net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAdapterReadsSecretField(t *testing.T) {
	var gotPath, gotAuth, gotAccept string
	server := httptest.NewTLSServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotAccept = r.Header.Get("Accept")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"tls.crt":"` + base64.StdEncoding.EncodeToString([]byte("cert")) + `"}}`))
	}))
	defer server.Close()

	adapter := New(Options{APIServer: server.URL, Token: "test-token", Client: server.Client()})
	body, err := adapter.Read(t.Context(), "k8s://production/tls-secret/tls.crt")
	require.NoError(t, err)
	require.Equal(t, "cert", string(body))
	require.Equal(t, "/api/v1/namespaces/production/secrets/tls-secret", gotPath)
	require.Equal(t, "Bearer test-token", gotAuth)
	require.Equal(t, "application/json", gotAccept)
}

func TestAdapterReadsTokenFile(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(tokenFile, []byte("file-token\n"), 0o600))

	var gotAuth string
	server := httptest.NewTLSServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		gotAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"data":{"tls.key":"` + base64.StdEncoding.EncodeToString([]byte("key")) + `"}}`))
	}))
	defer server.Close()

	adapter := New(Options{APIServer: server.URL, TokenFile: tokenFile, Client: server.Client()})
	body, err := adapter.Read(t.Context(), "k8s://production/tls-secret/tls.key")
	require.NoError(t, err)
	require.Equal(t, "key", string(body))
	require.Equal(t, "Bearer file-token", gotAuth)
}

func TestAdapterRejectsMissingField(t *testing.T) {
	server := httptest.NewTLSServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, _ *stdhttp.Request) {
		_, _ = w.Write([]byte(`{"data":{}}`))
	}))
	defer server.Close()

	_, err := New(Options{APIServer: server.URL, Token: "t", Client: server.Client()}).Read(
		t.Context(),
		"k8s://production/tls-secret/tls.crt",
	)
	require.ErrorContains(t, err, `field "tls.crt" not found`)
}

func TestAdapterRejectsNonSuccessStatus(t *testing.T) {
	server := httptest.NewTLSServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, _ *stdhttp.Request) {
		w.WriteHeader(stdhttp.StatusForbidden)
	}))
	defer server.Close()

	_, err := New(Options{APIServer: server.URL, Token: "t", Client: server.Client()}).Read(
		t.Context(),
		"k8s://production/tls-secret/tls.crt",
	)
	require.ErrorContains(t, err, "403")
}

func TestAdapterRejectsInvalidLocations(t *testing.T) {
	adapter := New(Options{Token: "t"})
	tests := []struct {
		name     string
		location string
		want     string
	}{
		{name: "wrong scheme", location: "https://production/secret/field", want: "scheme must be k8s"},
		{name: "userinfo", location: "k8s://user@production/secret/field", want: "userinfo is not supported"},
		{name: "missing namespace", location: "k8s:///secret/field", want: "namespace is required"},
		{name: "namespace port", location: "k8s://production:6443/secret/field", want: "must not contain a port"},
		{name: "missing field", location: "k8s://production/secret", want: "must be k8s://"},
		{name: "extra path", location: "k8s://production/secret/field/extra", want: "must be k8s://"},
		{name: "query", location: "k8s://production/secret/field?x=1", want: "not supported"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := adapter.Read(t.Context(), test.location)
			require.ErrorContains(t, err, test.want)
		})
	}
}

func TestAdapterAPIServerFromEnvironment(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "127.0.0.1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "6443")
	require.Equal(t, "https://127.0.0.1:6443", New(Options{}).apiServer())
	require.Equal(t, "https://example.com", New(Options{APIServer: "https://example.com"}).apiServer())
}

func TestAdapterScheme(t *testing.T) {
	require.Equal(t, []string{"k8s"}, New(Options{}).Schemes())
}
