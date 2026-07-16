# tlsreload

面向 Go TLS 服务的多证书热重载仓库。

`tlsreload` 从本地文件、HTTP(S) 或外部 adapter 加载多组证书和私钥，根据证书的
DNS Subject Alternative Names（SAN）自动建立 SNI 索引，并提供可直接赋给
`tls.Config.GetCertificate` 的回调。证书更新失败时只保留该证书的上一份有效版本，
不会阻塞其他证书更新。

## 功能

- 同一服务加载多组证书，并根据客户端 SNI 自动选择。
- 支持精确域名、单层通配符域名，以及同一域名的多个候选证书。
- SNI 未匹配或客户端未发送 SNI 时使用显式配置的默认证书。
- 使用文件系统事件定向重载受影响的证书。
- 监听父目录，可覆盖临时文件写入后 rename 替换的更新方式。
- 每张证书使用独立兜底轮询和失败重试，不互相阻塞。
- 无效证书、私钥不匹配或部分写入时保留上一份有效证书。
- 支持本地路径、`file://`、HTTP(S) 以及外部 adapter 来源。
- 支持手动重载指定证书或全部证书，并提供证书状态查询。

本包只管理证书生命周期。TLS 最低版本、CipherSuites、ALPN、客户端证书认证等策略由
应用自己的 `tls.Config` 管理。

## 安装

```sh
go get github.com/lwmacct/260614-go-pkg-tlsreload
```

## 使用

```go
package main

import (
	"context"
	"crypto/tls"
	"net/http"

	"github.com/lwmacct/260614-go-pkg-tlsreload/pkg/tlsreload"
)

func main() {
	config := tlsreload.DefaultConfig()
	config.Enabled = true
	config.DefaultCertificate = "main"
	config.Certificates = []tlsreload.CertificateSource{
		{
			ID:          "main",
			Certificate: "/etc/ssl/example/fullchain.pem",
			PrivateKey:  "/etc/ssl/example/privkey.pem",
		},
		{
			ID:          "api",
			Certificate: "/etc/ssl/api/fullchain.pem",
			PrivateKey:  "/etc/ssl/api/privkey.pem",
		},
	}
	if !config.Enabled {
		return
	}

	store, err := tlsreload.New(context.Background(), config)
	if err != nil {
		panic(err)
	}
	defer func() { _ = store.Close() }()

	server := &http.Server{
		Addr:    ":443",
		Handler: http.DefaultServeMux,
		TLSConfig: &tls.Config{
			MinVersion:     tls.VersionTLS13,
			GetCertificate: store.GetCertificate,
		},
	}

	panic(server.ListenAndServeTLS("", ""))
}
```

`Config.Enabled` 是供应用配置文件和命令行 flag 绑定的应用层开关。`tlsreload` 本身不会读取
它；调用方负责据此决定是否创建 `Store`、是否配置 HTTPS。这样 `Config.Validate()` 和 `New`
只处理证书仓库自身的约束，不会因为一个上层开关跳过错误配置。

加载部分 JSON 配置时，应先调用 `DefaultConfig()`，再将 JSON 覆盖到返回值上，未出现的字段
会保留默认值：

```go
config := tlsreload.DefaultConfig()
if err := json.Unmarshal(data, &config); err != nil {
	return err
}
if !config.Enabled {
	return nil
}
store, err := tlsreload.New(ctx, config)
```

`Certificates` 中的顺序是候选证书的优先顺序。多个证书包含相同 SAN 时，仓库依次调用
`tls.ClientHelloInfo.SupportsCertificate`，选择客户端支持的第一个证书。这可用于为同一域名
同时提供 RSA 和 ECDSA 证书。

## SNI 选择规则

域名只从叶子证书的 DNS SAN 获取，不读取 Common Name，也不需要在配置中重复声明域名。

选择顺序如下：

1. 精确匹配，例如 `api.example.com`。
2. 单层通配符匹配，例如 `*.service.example.com` 匹配
   `one.service.example.com`，但不匹配 `deep.one.service.example.com`。
3. 使用 `DefaultCertificate` 指定的证书。

非默认证书必须至少包含一个 DNS SAN，否则启动或该证书的后续重载会失败。默认证书可以
没有 DNS SAN，用于无 SNI、IP 访问或未知域名回退。

证书轮换后 SAN 发生变化时，SNI 索引会随成功加载的新证书一起原子更新。

## 重载行为

本地来源通过文件系统事件触发定向重载。每张证书同时拥有独立的兜底轮询器，用于覆盖
事件丢失、watcher 不可用或远端来源变化。

- `PollInterval > 0`：兜底轮询间隔；设为 `0` 时关闭轮询。
- `RetryInterval > 0`：单张证书重载失败后的重试间隔；设为 `0` 时等待下一个正常轮询周期。
- `PollJitterRatio`：成功轮询后的向下随机抖动比例，范围为 `[0, 1)`；设为 `0` 时不抖动。
- `DefaultConfig()` 默认使用 `5 * time.Minute`、`2 * time.Second` 和 `0.10`。

首次创建 `Store` 时所有证书都必须成功加载。启动后的重载按证书独立提交：成功的证书立即
生效，失败的证书保留旧版本。`ReloadAll` 可能因此返回聚合错误，同时仍成功更新其中一部分
证书。

```go
err := store.Reload(ctx, "api", "admin") // 只重载指定证书
err = store.ReloadAll(ctx)               // 重载全部证书
err = store.Reload(ctx)                  // 等价于 ReloadAll
```

## 状态查询

```go
for _, status := range store.Status() {
	fmt.Printf(
		"id=%s names=%v version=%s expires=%s last_reload=%s error=%v\n",
		status.ID,
		status.ServerNames,
		status.Version,
		status.NotAfter,
		status.LastReload,
		status.LastError,
	)
}
```

`Status` 按 `Config.Certificates` 的配置顺序返回。`LastError` 只代表最近一次重载错误，
不表示当前没有可用证书；发生错误时当前活动版本会继续提供 TLS 握手。

## 证书来源

`CertificateSource.Certificate` 和 `CertificateSource.PrivateKey` 支持：

- 本地路径：`/etc/ssl/fullchain.pem`
- 文件 URI：`file:///etc/ssl/fullchain.pem`
- HTTPS URL：`https://user:pass@example.com/fullchain.pem`
- HTTP URL：`http://example.com/fullchain.pem`，需要 `Config.AllowInsecureHTTP`
- 1Password：`op://vault/item/field`
- Vault：`vault://secret/data/prod/tls?field=fullchain`
- Git：`git://repo-name/path/in/repo.pem?ref=main`
- S3：`s3://bucket-name/path/in/bucket.pem?versionId=...`

HTTP(S) URL 可以通过 URL userinfo 设置 Basic Auth，日志会隐藏密码。

## Adapters

所有来源都通过 `Adapter` 读取。`file`、`http` 和 `https` adapters 默认注册；
`op://`、`vault://`、`git://`、`s3://` 需要通过 `WithAdapters` 显式注入。

如果使用 `WithoutDefaultAdapters()`，调用方需要自行注册包括 file 和 HTTP 在内的全部来源。

### 1Password

```go
option := tlsreload.WithAdapters(
	op.New(op.Options{TokenEnv: op.DefaultTokenEnv}),
)
```

`op.Adapter` 默认从 `OP_SERVICE_ACCOUNT_TOKEN` 读取 token。生产配置建议在
`op://vault/item/field` 中使用 item ID，避免同名 item 造成歧义。

### Vault

```go
config := tlsreload.DefaultConfig()
config.DefaultCertificate = "prod"
config.Certificates = []tlsreload.CertificateSource{
	{
		ID:          "prod",
		Certificate: "vault://secret/prod/tls?kv=v2&field=fullchain",
		PrivateKey:  "vault://secret/prod/tls?kv=v2&field=privkey",
	},
}

option := tlsreload.WithAdapters(
	vault.New(vault.Options{Address: "https://vault.example.com"}),
)

store, err := tlsreload.New(ctx, config, option)
```

Vault adapter 支持 raw logical path、KV v2 便捷路径、namespace、指定版本和注入已认证 client。

### Git

```go
option := tlsreload.WithAdapters(
	git.New(git.Options{
		CacheDir: "/var/cache/tlsreload/git",
		Repositories: map[string]git.Repository{
			"infra-certs": {
				URL:        "git@github.com:example/infra-certs.git",
				DefaultRef: "main",
			},
		},
	}),
)
```

证书位置可使用 `git://infra-certs/prod/fullchain.pem?ref=main`。生产环境建议使用 tag 或
commit SHA，确保内容可复现。

### S3

```go
option := tlsreload.WithAdapters(
	s3.New(s3.Options{Region: "us-east-1"}),
)
```

S3-compatible 服务可另外配置 endpoint、path-style 和静态凭据。

## API

```go
type CertificateSource struct {
	ID          string
	Certificate string
	PrivateKey  string
}

type Config struct {
	Enabled            bool
	Certificates       []CertificateSource
	DefaultCertificate string
	PollInterval       time.Duration
	RetryInterval      time.Duration
	PollJitterRatio    float64
	AllowInsecureHTTP  bool
}

type Adapter interface {
	Schemes() []string
	Read(ctx context.Context, location string) ([]byte, error)
}

type Watcher interface {
	WatchPaths(location string) ([]string, error)
}
```

主要方法：

```go
config := tlsreload.DefaultConfig()
store, err := tlsreload.New(ctx, config,
	tlsreload.WithLogger(logger),
	tlsreload.WithHTTPClient(httpClient),
	tlsreload.WithAdapters(adapters...),
)
certificate, err := store.GetCertificate(clientHello)
err = store.Reload(ctx, "certificate-id")
err = store.ReloadAll(ctx)
statuses := store.Status()
err = store.Close()
```

`WithLogger`、`WithHTTPClient`、`WithAdapters` 和 `WithoutDefaultAdapters` 只注入不能可靠落盘的
运行时对象。多个 Option 按传入顺序应用。
