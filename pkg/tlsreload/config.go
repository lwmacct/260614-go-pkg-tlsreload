package tlsreload

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// CertificateSource identifies one certificate and private-key pair.
// Certificate and PrivateKey may be local paths or adapter-backed URIs.
type CertificateSource struct {
	ID          string `json:"id"          desc:"证书的稳定标识"`
	Certificate string `json:"certificate" desc:"TLS 证书路径或 URI"`
	PrivateKey  string `json:"private-key" desc:"TLS 私钥路径或 URI"`
}

// Config describes a hot-reloadable certificate store.
type Config struct {
	Certificates       []CertificateSource `json:"certificates"        desc:"TLS 证书来源列表"`
	DefaultCertificate string              `json:"default-certificate" desc:"未匹配 SNI 时使用的证书 ID"`
	PollInterval       time.Duration       `json:"poll-interval"        desc:"证书来源兜底轮询间隔"`
	RetryInterval      time.Duration       `json:"retry-interval"       desc:"证书重载失败后的重试间隔"`
}

// Validate checks configuration invariants before any certificate is loaded.
func (c Config) Validate() error {
	if len(c.Certificates) == 0 {
		return errors.New("tls certificate sources are required")
	}
	if strings.TrimSpace(c.DefaultCertificate) == "" {
		return errors.New("tls default certificate is required")
	}
	if c.PollInterval < 0 {
		return errors.New("tls poll interval must not be negative")
	}
	if c.RetryInterval < 0 {
		return errors.New("tls retry interval must not be negative")
	}

	defaultID := strings.TrimSpace(c.DefaultCertificate)
	seen := make(map[string]struct{}, len(c.Certificates))
	for index, source := range c.Certificates {
		id := strings.TrimSpace(source.ID)
		if id == "" {
			return fmt.Errorf("tls certificate source %d id is required", index)
		}
		if _, exists := seen[id]; exists {
			return fmt.Errorf("tls certificate id %q is configured more than once", id)
		}
		seen[id] = struct{}{}
		if strings.TrimSpace(source.Certificate) == "" {
			return fmt.Errorf("tls certificate source %q certificate is required", id)
		}
		if strings.TrimSpace(source.PrivateKey) == "" {
			return fmt.Errorf("tls certificate source %q private key is required", id)
		}
	}
	if _, exists := seen[defaultID]; !exists {
		return fmt.Errorf("tls default certificate %q is not configured", defaultID)
	}
	return nil
}
