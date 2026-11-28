package tlsreload

import (
	"log/slog"
	"net/http"
)

// Option configures code-only runtime dependencies. File-friendly settings
// belong in Config. Options are applied in order before final validation.
type Option interface {
	apply(options *storeOptions) error
}

type storeOptions struct {
	logger                 *slog.Logger
	httpClient             *http.Client
	adapters               []Adapter
	disableDefaultAdapters bool
}

type optionFunc func(*storeOptions) error

func (f optionFunc) apply(options *storeOptions) error { return f(options) }

// WithLogger supplies the logger used for background reload failures and
// successful certificate loads.
func WithLogger(logger *slog.Logger) Option {
	return optionFunc(func(options *storeOptions) error {
		options.logger = logger
		return nil
	})
}

// WithHTTPClient supplies the client used by the built-in HTTP and HTTPS
// adapter.
func WithHTTPClient(client *http.Client) Option {
	return optionFunc(func(options *storeOptions) error {
		options.httpClient = client
		return nil
	})
}

// WithAdapters supplies additional material adapters. If an adapter claims a
// scheme handled by a built-in default, the entire default adapter is replaced,
// so the provided adapter must also claim every other scheme it needs to keep.
// The slice is cloned; adapter implementations remain owned by the caller.
func WithAdapters(adapters ...Adapter) Option {
	configured := append([]Adapter(nil), adapters...)
	return optionFunc(func(options *storeOptions) error {
		options.adapters = append([]Adapter(nil), configured...)
		return nil
	})
}

// WithoutDefaultAdapters disables the built-in file, HTTP(S), exec, and
// Kubernetes adapters. Callers must provide every required adapter with
// WithAdapters.
func WithoutDefaultAdapters() Option {
	return optionFunc(func(options *storeOptions) error {
		options.disableDefaultAdapters = true
		return nil
	})
}
