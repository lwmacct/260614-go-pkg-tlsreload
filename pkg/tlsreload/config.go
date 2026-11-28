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

// Config contains all file-friendly certificate store settings. Runtime Go
// objects are supplied to New through Option values.
type Config struct {
	// Enabled is an application-level switch provided for config and flag
	// binding. This package intentionally does not inspect it; callers decide
	// whether to construct and use a Store.
	Enabled            bool                `json:"enabled"             desc:"是否在调用方中启用 TLS 证书热重载"`
	Certificates       []CertificateSource `json:"certificates"        desc:"TLS 证书来源列表"`
	DefaultCertificate string              `json:"default-certificate" desc:"未匹配 SNI 时使用的证书 ID"`
	PollInterval       time.Duration       `json:"poll-interval"        desc:"证书来源兜底轮询间隔, 0 表示关闭轮询"`
	RetryInterval      time.Duration       `json:"retry-interval"       desc:"证书重载失败后的重试间隔"`
	PollJitterRatio    float64             `json:"poll-jitter-ratio"    desc:"成功轮询后的向下随机抖动比例"`
	ReloadTimeout      time.Duration       `json:"reload-timeout"       desc:"单次证书加载的超时时间, 0 表示不限制"`
	AllowInsecureHTTP  bool                `json:"allow-insecure-http"  desc:"允许通过明文 HTTP 读取证书材料"`
}

// DefaultConfig returns the default reload timings. Decode partial JSON into
// this value so omitted fields retain their defaults.
func DefaultConfig() Config {
	return Config{
		PollInterval:    defaultPollInterval,
		RetryInterval:   defaultRetryInterval,
		PollJitterRatio: defaultPollJitter,
		ReloadTimeout:   defaultReloadTimeout,
	}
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
	if c.PollJitterRatio < 0 || c.PollJitterRatio >= 1 {
		return errors.New("tls poll jitter ratio must be >= 0 and < 1")
	}
	if c.ReloadTimeout < 0 {
		return errors.New("tls reload timeout must not be negative")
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

func (c Config) clone() Config {
	c.Certificates = append([]CertificateSource(nil), c.Certificates...)
	return c
}
