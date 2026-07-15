//go:build op_integration

package op_test

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"testing"
	"time"

	"github.com/lwmacct/260614-go-pkg-tlsreload/pkg/adapters/op"
	"github.com/lwmacct/260614-go-pkg-tlsreload/pkg/tlsreload"
)

const (
	onePasswordIntegrationCert = "op://op-bendian-infra/jwf6zxhmglqdaezvsr5ueuukiy/fullchain"
	onePasswordIntegrationKey  = "op://op-bendian-infra/jwf6zxhmglqdaezvsr5ueuukiy/privkey"
)

func TestOnePasswordServiceAccountIntegration(t *testing.T) {
	tests := []struct {
		name    string
		envName string
		options tlsreload.Options
	}{
		{
			name:    "custom token env",
			envName: "OP_TOKEN",
			options: tlsreload.Options{
				Adapters: []tlsreload.Adapter{
					op.New(op.Options{TokenEnv: "OP_TOKEN"}),
				},
			},
		},
		{
			name:    "default token env",
			envName: op.DefaultTokenEnv,
			options: tlsreload.Options{
				Adapters: []tlsreload.Adapter{
					op.New(op.Options{}),
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if os.Getenv(test.envName) == "" {
				t.Skipf("%s is empty", test.envName)
			}

			store, err := tlsreload.New(t.Context(), tlsreload.Config{
				DefaultCertificate: "primary",
				Certificates: []tlsreload.CertificateSource{
					{
						ID:          "primary",
						Certificate: onePasswordIntegrationCert,
						PrivateKey:  onePasswordIntegrationKey,
					},
				},
			}, test.options)
			if err != nil {
				t.Fatalf("new store: %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })

			certificate, err := store.GetCertificate(nil)
			if err != nil {
				t.Fatalf("get certificate: %v", err)
			}
			if len(certificate.Certificate) == 0 {
				t.Fatal("loaded certificate has no leaf certificates")
			}
			leaf, err := x509.ParseCertificate(certificate.Certificate[0])
			if err != nil {
				t.Fatalf("parse leaf certificate: %v", err)
			}
			if leaf.Subject.CommonName == "" {
				t.Fatal("common name is empty")
			}
			statuses := store.Status()
			if len(statuses) != 1 || statuses[0].Version == "" {
				t.Fatal("store certificate version is empty")
			}

			assertTLSHandshakeUsesStoreCertificate(t, store)
		})
	}
}

func assertTLSHandshakeUsesStoreCertificate(t *testing.T, store *tlsreload.Store) {
	t.Helper()

	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: store.GetCertificate,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	serverErr := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer func() { _ = conn.Close() }()

		tlsConn, ok := conn.(*tls.Conn)
		if !ok {
			serverErr <- nil
			return
		}
		serverErr <- tlsConn.Handshake()
	}()

	clientConn, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{
		ServerName:         "lwmacct.com",
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	_ = clientConn.Close()

	select {
	case err := <-serverErr:
		if err != nil && !isClosedNetworkConnection(err) {
			t.Fatalf("server handshake: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server handshake timed out")
	}
}

func isClosedNetworkConnection(err error) bool {
	if err == nil {
		return false
	}
	return os.IsTimeout(err) || err == net.ErrClosed
}
