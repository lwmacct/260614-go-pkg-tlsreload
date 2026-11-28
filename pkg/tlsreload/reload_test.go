package tlsreload

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/stretchr/testify/require"
)

func TestStoreSelectsCertificatesBySNI(t *testing.T) {
	disableFSWatcher(t)
	defaultCert, defaultKey := writeTLSFiles(t, "default", []string{"example.com", "www.example.com"})
	apiCert, apiKey := writeTLSFiles(t, "api", []string{"api.example.com", "alt.example.com"})
	wildcardCert, wildcardKey := writeTLSFiles(t, "wildcard", []string{"*.service.example.com"})

	store := newTestStore(t, Config{
		DefaultCertificate: "default",
		Certificates: []CertificateSource{
			{ID: "default", Certificate: defaultCert, PrivateKey: defaultKey},
			{ID: "api", Certificate: apiCert, PrivateKey: apiKey},
			{ID: "wildcard", Certificate: wildcardCert, PrivateKey: wildcardKey},
		},
	})

	assertSelectedCertificate(t, store, "api.example.com", apiCert, apiKey)
	assertSelectedCertificate(t, store, "ALT.EXAMPLE.COM.", apiCert, apiKey)
	assertSelectedCertificate(t, store, "one.service.example.com", wildcardCert, wildcardKey)
	assertSelectedCertificate(t, store, "deep.one.service.example.com", defaultCert, defaultKey)
	assertSelectedCertificate(t, store, "unknown.example.com", defaultCert, defaultKey)
	assertSelectedCertificate(t, store, "", defaultCert, defaultKey)

	selected, err := store.GetCertificate(nil)
	require.NoError(t, err)
	defaultCertPEM := mustReadTestFile(t, defaultCert)
	defaultKeyPEM := mustReadTestFile(t, defaultKey)
	require.Equal(t, mustParseKeyPair(t, defaultCertPEM, defaultKeyPEM).Certificate[0], selected.Certificate[0])
}

func TestNormalizeServerNameTrimsTrailingDots(t *testing.T) {
	require.Equal(t, "example.com", normalizeServerName(" Example.COM... "))
	require.Equal(t, "example.com", normalizeServerName("example.com."))
}

func TestWildcardServerNameRejectsWildcardInput(t *testing.T) {
	require.Empty(t, wildcardServerName("*.example.com"))
	require.Empty(t, wildcardServerName("a.*"))
	require.Equal(t, "*.example.com", wildcardServerName("a.example.com"))
}

func FuzzServerNameHelpers(f *testing.F) {
	f.Add("Example.COM.")
	f.Add("*.Example.com")
	f.Add("")
	f.Add("a.b.example.com")
	f.Add(" . ")
	f.Fuzz(func(t *testing.T, value string) {
		normalized := normalizeServerName(value)
		if normalized != strings.ToLower(normalized) {
			t.Fatalf("normalized server name %q is not lowercase", normalized)
		}
		if strings.HasSuffix(normalized, ".") {
			t.Fatalf("normalized server name %q keeps a trailing dot", normalized)
		}

		wildcard := wildcardServerName(normalized)
		if wildcard == "" {
			return
		}
		suffix, ok := strings.CutPrefix(wildcard, "*.")
		if !ok || suffix == "" || strings.Contains(suffix, "*") {
			t.Fatalf("invalid wildcard %q for %q", wildcard, value)
		}
	})
}

func TestStoreUsesConfigurationOrderForOverlappingCertificates(t *testing.T) {
	disableFSWatcher(t)
	defaultCert, defaultKey := writeTLSFiles(t, "default", []string{"default.example.com"})
	firstCert, firstKey := writeTLSFiles(t, "first", []string{"shared.example.com"})
	secondCert, secondKey := writeTLSFiles(t, "second", []string{"shared.example.com"})
	store := newTestStore(t, Config{
		DefaultCertificate: "default",
		Certificates: []CertificateSource{
			{ID: "default", Certificate: defaultCert, PrivateKey: defaultKey},
			{ID: "first", Certificate: firstCert, PrivateKey: firstKey},
			{ID: "second", Certificate: secondCert, PrivateKey: secondKey},
		},
	})

	assertSelectedCertificate(t, store, "shared.example.com", firstCert, firstKey)
}

func TestTLSHandshakeUsesSNISelectedCertificate(t *testing.T) {
	disableFSWatcher(t)
	defaultCert, defaultKey := writeTLSFiles(t, "default", []string{"lwmacct.com"})
	streamCert, streamKey := writeTLSFiles(t, "stream", []string{"aigc.stream"})
	store := newTestStore(t, Config{
		DefaultCertificate: "default",
		Certificates: []CertificateSource{
			{ID: "default", Certificate: defaultCert, PrivateKey: defaultKey},
			{ID: "stream", Certificate: streamCert, PrivateKey: streamKey},
		},
	})

	serverConn, clientConn := net.Pipe()
	defer func() { _ = serverConn.Close() }()
	defer func() { _ = clientConn.Close() }()
	deadline := time.Now().Add(5 * time.Second)
	require.NoError(t, serverConn.SetDeadline(deadline))
	require.NoError(t, clientConn.SetDeadline(deadline))
	streamPEM := mustReadTestFile(t, streamCert)
	rootCAs := x509.NewCertPool()
	require.True(t, rootCAs.AppendCertsFromPEM(streamPEM))

	serverTLS := tls.Server(serverConn, &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: store.GetCertificate,
	})
	clientTLS := tls.Client(clientConn, &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: "aigc.stream",
		RootCAs:    rootCAs,
	})
	serverError := make(chan error, 1)
	go func() {
		serverError <- serverTLS.HandshakeContext(t.Context())
	}()
	require.NoError(t, clientTLS.HandshakeContext(t.Context()))
	require.NoError(t, <-serverError)

	block, _ := pem.Decode(streamPEM)
	require.NotNil(t, block)
	require.Equal(t, block.Bytes, clientTLS.ConnectionState().PeerCertificates[0].Raw)
}

func TestStoreReloadUpdatesSANIndex(t *testing.T) {
	disableFSWatcher(t)
	defaultCert, defaultKey := writeTLSFiles(t, "default", []string{"default.example.com"})
	apiCert, apiKey := writeTLSFiles(t, "api", []string{"old.example.com"})
	store := newTestStore(t, Config{
		DefaultCertificate: "default",
		Certificates: []CertificateSource{
			{ID: "default", Certificate: defaultCert, PrivateKey: defaultKey},
			{ID: "api", Certificate: apiCert, PrivateKey: apiKey},
		},
	})

	nextCert, nextKey := mustGenerateTLSPair(t, "api-next", "new.example.com")
	require.NoError(t, os.WriteFile(apiCert, nextCert, 0o600))
	require.NoError(t, os.WriteFile(apiKey, nextKey, 0o600))
	require.NoError(t, store.Reload(t.Context(), "api"))

	assertSelectedCertificate(t, store, "old.example.com", defaultCert, defaultKey)
	assertSelectedCertificate(t, store, "new.example.com", apiCert, apiKey)
	require.Equal(t, []string{"new.example.com"}, store.Status()[1].ServerNames)
}

func TestReloadAllCommitsHealthyCertificatesAndRetainsFailedOnes(t *testing.T) {
	disableFSWatcher(t)
	defaultCert, defaultKey := writeTLSFiles(t, "default", []string{"default.example.com"})
	apiCert, apiKey := writeTLSFiles(t, "api", []string{"api.example.com"})
	store := newTestStore(t, Config{
		DefaultCertificate: "default",
		Certificates: []CertificateSource{
			{ID: "default", Certificate: defaultCert, PrivateKey: defaultKey},
			{ID: "api", Certificate: apiCert, PrivateKey: apiKey},
		},
	})

	previousAPI, err := store.GetCertificate(&tls.ClientHelloInfo{ServerName: "api.example.com"})
	require.NoError(t, err)
	previousAPIDER := append([]byte(nil), previousAPI.Certificate[0]...)
	previousStatuses := store.Status()

	nextDefaultCert, nextDefaultKey := mustGenerateTLSPair(t, "default-next", "default.example.com")
	require.NoError(t, os.WriteFile(defaultCert, nextDefaultCert, 0o600))
	require.NoError(t, os.WriteFile(defaultKey, nextDefaultKey, 0o600))
	require.NoError(t, os.WriteFile(apiCert, []byte("bad certificate"), 0o600))
	require.NoError(t, os.WriteFile(apiKey, []byte("bad private key"), 0o600))

	err = store.ReloadAll(t.Context())
	require.ErrorContains(t, err, `reload tls certificate "api"`)
	assertSelectedCertificate(t, store, "default.example.com", defaultCert, defaultKey)

	currentAPI, getErr := store.GetCertificate(&tls.ClientHelloInfo{ServerName: "api.example.com"})
	require.NoError(t, getErr)
	require.Equal(t, previousAPIDER, currentAPI.Certificate[0])

	statuses := store.Status()
	require.NotEqual(t, previousStatuses[0].Version, statuses[0].Version)
	require.NoError(t, statuses[0].LastError)
	require.Equal(t, previousStatuses[1].Version, statuses[1].Version)
	require.Error(t, statuses[1].LastError)
}

func TestStoreRetainsCertificateDuringPartialUpdate(t *testing.T) {
	disableFSWatcher(t)
	certFile, keyFile := writeTLSFiles(t, "default", []string{"example.com"})
	store := newTestStore(t, Config{
		DefaultCertificate: "default",
		Certificates: []CertificateSource{
			{ID: "default", Certificate: certFile, PrivateKey: keyFile},
		},
	})
	previous, err := store.GetCertificate(nil)
	require.NoError(t, err)
	previousDER := append([]byte(nil), previous.Certificate[0]...)

	nextCert, nextKey := mustGenerateTLSPair(t, "next", "example.com")
	require.NoError(t, os.WriteFile(certFile, nextCert, 0o600))
	require.Error(t, store.Reload(t.Context(), "default"))
	current, err := store.GetCertificate(nil)
	require.NoError(t, err)
	require.Equal(t, previousDER, current.Certificate[0])

	require.NoError(t, os.WriteFile(keyFile, nextKey, 0o600))
	require.NoError(t, store.Reload(t.Context(), "default"))
	assertSelectedCertificate(t, store, "example.com", certFile, keyFile)
}

func TestStoreReloadsOnlyCertificateAffectedByFileEvent(t *testing.T) {
	defaultCert, defaultKey := writeTLSFiles(t, "default", []string{"default.example.com"})
	apiCert, apiKey := writeTLSFiles(t, "api", []string{"api.example.com"})
	store := newTestStore(t, Config{
		DefaultCertificate: "default",
		Certificates: []CertificateSource{
			{ID: "default", Certificate: defaultCert, PrivateKey: defaultKey},
			{ID: "api", Certificate: apiCert, PrivateKey: apiKey},
		},
	})
	previousDefaultVersion := store.Status()[0].Version

	nextCert, nextKey := mustGenerateTLSPair(t, "api-next", "api.example.com")
	require.NoError(t, os.WriteFile(apiCert, nextCert, 0o600))
	require.NoError(t, os.WriteFile(apiKey, nextKey, 0o600))
	require.Eventually(t, func() bool {
		return store.Status()[1].Version == tlsMaterialVersion(nextCert, nextKey)
	}, 2*time.Second, 10*time.Millisecond)
	require.Equal(t, previousDefaultVersion, store.Status()[0].Version)
}

func TestStoreReloadsEachCertificateFromIndependentPoller(t *testing.T) {
	disableFSWatcher(t)
	defaultCert, defaultKey := writeTLSFiles(t, "default", []string{"default.example.com"})
	apiCert, apiKey := writeTLSFiles(t, "api", []string{"api.example.com"})
	store := newTestStore(t, Config{
		DefaultCertificate: "default",
		PollInterval:       10 * time.Millisecond,
		RetryInterval:      10 * time.Millisecond,
		Certificates: []CertificateSource{
			{ID: "default", Certificate: defaultCert, PrivateKey: defaultKey},
			{ID: "api", Certificate: apiCert, PrivateKey: apiKey},
		},
	})

	nextCert, nextKey := mustGenerateTLSPair(t, "api-next", "api.example.com")
	require.NoError(t, os.WriteFile(apiCert, nextCert, 0o600))
	require.NoError(t, os.WriteFile(apiKey, nextKey, 0o600))
	require.Eventually(t, func() bool {
		return store.Status()[1].Version == tlsMaterialVersion(nextCert, nextKey)
	}, time.Second, 10*time.Millisecond)
}

func TestReloadRejectsUnknownCertificateBeforeChangingAnything(t *testing.T) {
	disableFSWatcher(t)
	certFile, keyFile := writeTLSFiles(t, "default", []string{"example.com"})
	store := newTestStore(t, Config{
		DefaultCertificate: "default",
		Certificates: []CertificateSource{
			{ID: "default", Certificate: certFile, PrivateKey: keyFile},
		},
	})
	version := store.Status()[0].Version

	err := store.Reload(t.Context(), "default", "unknown")
	require.ErrorContains(t, err, `certificate "unknown" is not configured`)
	require.Equal(t, version, store.Status()[0].Version)
}

func TestNewLoadsCertificatesFromHTTPS(t *testing.T) {
	disableFSWatcher(t)
	certPEM, keyPEM := mustGenerateTLSPair(t, "https", "https.example.com")
	server := newTLSMaterialServer(t, certPEM, keyPEM, "user", "pass")
	defer server.Close()

	store := newTestStore(t, Config{
		DefaultCertificate: "default",
		Certificates: []CertificateSource{
			{
				ID:          "default",
				Certificate: server.URLWithUser("/fullchain.pem", "user", "pass"),
				PrivateKey:  server.URLWithUser("/privkey.pem", "user", "pass"),
			},
		},
	}, WithHTTPClient(server.Client()))
	selected, err := store.GetCertificate(nil)
	require.NoError(t, err)
	require.Equal(t, mustParseKeyPair(t, certPEM, keyPEM).Certificate[0], selected.Certificate[0])
}

func TestNewRejectsHTTPByDefaultAndAllowsItExplicitly(t *testing.T) {
	disableFSWatcher(t)
	certPEM, keyPEM := mustGenerateTLSPair(t, "http", "http.example.com")
	server := newTLSMaterialServer(t, certPEM, keyPEM, "", "")
	defer server.Close()
	config := Config{
		DefaultCertificate: "default",
		Certificates: []CertificateSource{
			{
				ID:          "default",
				Certificate: server.HTTPURL("/fullchain.pem"),
				PrivateKey:  server.HTTPURL("/privkey.pem"),
			},
		},
	}

	_, err := New(t.Context(), config)
	require.Error(t, err)
	config.AllowInsecureHTTP = true
	store := newTestStore(t, config)
	selected, err := store.GetCertificate(nil)
	require.NoError(t, err)
	require.Equal(t, mustParseKeyPair(t, certPEM, keyPEM).Certificate[0], selected.Certificate[0])
}

func TestAdapterReloadFailureIsExposedInStatus(t *testing.T) {
	certPEM, keyPEM := mustGenerateTLSPair(t, "adapter", "adapter.example.com")
	readError := false
	adapter := adapterFunc{
		scheme: "secret",
		read: func(_ context.Context, location string) ([]byte, error) {
			if readError {
				return nil, errors.New("secret temporarily unavailable")
			}
			if location == "secret://certificate" {
				return certPEM, nil
			}
			return keyPEM, nil
		},
	}
	store := newTestStore(t, Config{
		DefaultCertificate: "default",
		Certificates: []CertificateSource{
			{ID: "default", Certificate: "secret://certificate", PrivateKey: "secret://private-key"},
		},
	}, WithAdapters(adapter))
	previous := store.Status()[0].Version

	readError = true
	require.Error(t, store.ReloadAll(t.Context()))
	require.Equal(t, previous, store.Status()[0].Version)
	require.ErrorContains(t, store.Status()[0].LastError, "temporarily unavailable")
}

func newTestStore(t *testing.T, config Config, options ...Option) *Store {
	t.Helper()
	store, err := New(t.Context(), config, options...)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	return store
}

func assertSelectedCertificate(t *testing.T, store *Store, serverName, certFile, keyFile string) {
	t.Helper()
	selected, err := store.GetCertificate(&tls.ClientHelloInfo{ServerName: serverName})
	require.NoError(t, err)
	certPEM := mustReadTestFile(t, certFile)
	keyPEM := mustReadTestFile(t, keyFile)
	want := mustParseKeyPair(t, certPEM, keyPEM)
	require.Equal(t, want.Certificate[0], selected.Certificate[0])
}

func writeTLSFiles(t *testing.T, commonName string, dnsNames []string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	certFile := filepath.Join(dir, "fullchain.pem")
	keyFile := filepath.Join(dir, "privkey.pem")
	certPEM, keyPEM := mustGenerateTLSPair(t, commonName, dnsNames...)
	require.NoError(t, os.WriteFile(certFile, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyFile, keyPEM, 0o600))
	return certFile, keyFile
}

func mustReadTestFile(t *testing.T, path string) []byte {
	t.Helper()
	// #nosec G304 -- every caller passes a path created by t.TempDir in this test suite.
	contents, err := os.ReadFile(path)
	require.NoError(t, err)
	return contents
}

func disableFSWatcher(t *testing.T) {
	t.Helper()
	previous := newFSNotifyWatcher
	newFSNotifyWatcher = func() (*fsnotify.Watcher, error) {
		return nil, errors.New("fsnotify disabled for test")
	}
	t.Cleanup(func() {
		newFSNotifyWatcher = previous
	})
}

type tlsMaterialServer struct {
	https *httptest.Server
	http  *httptest.Server
}

func newTLSMaterialServer(t *testing.T, certPEM, keyPEM []byte, username, password string) *tlsMaterialServer {
	t.Helper()
	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if username != "" || password != "" {
			gotUsername, gotPassword, ok := request.BasicAuth()
			if !ok || gotUsername != username || gotPassword != password {
				writer.WriteHeader(http.StatusUnauthorized)
				return
			}
		}
		switch request.URL.Path {
		case "/fullchain.pem":
			_, _ = writer.Write(certPEM)
		case "/privkey.pem":
			_, _ = writer.Write(keyPEM)
		default:
			writer.WriteHeader(http.StatusNotFound)
		}
	})
	return &tlsMaterialServer{
		https: httptest.NewTLSServer(handler),
		http:  httptest.NewServer(handler),
	}
}

func (s *tlsMaterialServer) Close() {
	s.https.Close()
	s.http.Close()
}

func (s *tlsMaterialServer) Client() *http.Client {
	return s.https.Client()
}

func (s *tlsMaterialServer) URLWithUser(path, username, password string) string {
	parsed, err := url.Parse(s.https.URL)
	if err != nil {
		panic(err)
	}
	parsed.Path = path
	parsed.User = url.UserPassword(username, password)
	return parsed.String()
}

func (s *tlsMaterialServer) HTTPURL(path string) string {
	parsed, err := url.Parse(s.http.URL)
	if err != nil {
		panic(err)
	}
	parsed.Path = path
	return parsed.String()
}

type adapterFunc struct {
	scheme string
	read   func(context.Context, string) ([]byte, error)
}

func (a adapterFunc) Schemes() []string {
	return []string{a.scheme}
}

func (a adapterFunc) Read(ctx context.Context, location string) ([]byte, error) {
	return a.read(ctx, location)
}

func mustGenerateTLSPair(t *testing.T, commonName string, dnsNames ...string) ([]byte, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          mustRandomSerial(t),
		Subject:               pkix.Name{CommonName: commonName},
		DNSNames:              dnsNames,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	certPEM := pemEncode("CERTIFICATE", der)
	keyPEM := pemEncode("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key))
	return certPEM, keyPEM
}

func mustRandomSerial(t *testing.T) *big.Int {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)
	return serial
}

func pemEncode(blockType string, bytes []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: bytes})
}

func mustParseKeyPair(t *testing.T, certPEM, keyPEM []byte) tls.Certificate {
	t.Helper()
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	return certificate
}
