package tlsreload

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"
	execadapter "github.com/lwmacct/260614-go-pkg-tlsreload/pkg/adapters/exec"
	fileadapter "github.com/lwmacct/260614-go-pkg-tlsreload/pkg/adapters/file"
	k8sadapter "github.com/lwmacct/260614-go-pkg-tlsreload/pkg/adapters/k8s"
	"github.com/lwmacct/260614-go-pkg-tlsreload/pkg/adapters/web"
)

const (
	defaultPollInterval  = 5 * time.Minute
	defaultRetryInterval = 2 * time.Second
	defaultPollJitter    = 0.10
	defaultReloadTimeout = 30 * time.Second
)

// CertificateStatus describes the active and most recent reload state of one certificate.
type CertificateStatus struct {
	ID          string
	ServerNames []string
	Version     string
	NotAfter    time.Time
	LastReload  time.Time
	LastError   error
}

// Store owns multiple hot-reloadable TLS certificates and selects them by SNI.
type Store struct {
	defaultID       string
	order           []string
	entries         map[string]*certificateEntry
	pollInterval    time.Duration
	retryInterval   time.Duration
	pollJitterRatio float64
	reloadTimeout   time.Duration
	logger          *slog.Logger
	loaderOptions   loaderOptions

	registry atomic.Pointer[registrySnapshot]
	commitMu sync.Mutex

	watcher    *fsnotify.Watcher
	watchIndex map[string][]string

	cancel    context.CancelFunc
	closeOnce sync.Once
	closeErr  error
	wg        sync.WaitGroup
}

type certificateEntry struct {
	source CertificateSource

	reloadMu sync.Mutex
	statusMu sync.RWMutex
	status   certificateReloadStatus
}

type certificateReloadStatus struct {
	lastReload time.Time
	lastError  error
}

type certificateSnapshot struct {
	id          string
	certificate tls.Certificate
	serverNames []string
	version     string
	notAfter    time.Time
}

type registrySnapshot struct {
	defaultCertificate *certificateSnapshot
	byID               map[string]*certificateSnapshot
	exact              map[string][]*certificateSnapshot
	wildcards          map[string][]*certificateSnapshot
}

// New loads every configured certificate and starts background reload
// activity. Config.Enabled is intentionally ignored.
func New(ctx context.Context, config Config, options ...Option) (*Store, error) {
	config = config.clone()
	runtime := storeOptions{}
	for index, option := range options {
		if option == nil {
			return nil, fmt.Errorf("tls option %d is nil", index)
		}
		if err := option.apply(&runtime); err != nil {
			return nil, fmt.Errorf("apply tls option %d: %w", index, err)
		}
	}
	if err := config.Validate(); err != nil {
		return nil, err
	}

	adapters, err := newAdapterMap(effectiveAdapters(config, runtime))
	if err != nil {
		return nil, err
	}

	storeCtx, cancel := context.WithCancel(ctx)
	store := &Store{
		defaultID:       strings.TrimSpace(config.DefaultCertificate),
		entries:         make(map[string]*certificateEntry, len(config.Certificates)),
		pollInterval:    config.PollInterval,
		retryInterval:   config.RetryInterval,
		pollJitterRatio: config.PollJitterRatio,
		reloadTimeout:   config.ReloadTimeout,
		logger:          runtime.logger,
		loaderOptions: loaderOptions{
			adapters: adapters,
		},
		cancel: cancel,
	}

	for _, configured := range config.Certificates {
		source, normalizeErr := normalizeCertificateSource(configured)
		if normalizeErr != nil {
			cancel()
			return nil, normalizeErr
		}
		store.order = append(store.order, source.ID)
		store.entries[source.ID] = &certificateEntry{source: source}
	}

	initial := make(map[string]*certificateSnapshot, len(store.entries))
	var loadErrors []error
	for _, id := range store.order {
		entry := store.entries[id]
		loadCtx, cancel := store.withReloadTimeout(storeCtx)
		snapshot, loadErr := store.loadCertificate(loadCtx, entry)
		cancel()
		if loadErr != nil {
			entry.recordFailure(loadErr)
			loadErrors = append(loadErrors, fmt.Errorf("load tls certificate %q: %w", id, loadErr))
			continue
		}
		initial[id] = snapshot
		entry.recordSuccess(time.Now())
	}
	if joinedErr := errors.Join(loadErrors...); joinedErr != nil {
		cancel()
		return nil, joinedErr
	}

	registry, err := buildRegistry(store.defaultID, store.order, initial)
	if err != nil {
		cancel()
		return nil, err
	}
	store.registry.Store(registry)

	watcher, watchIndex, err := store.newWatcher()
	switch {
	case errors.Is(err, errNoLocalWatchSources):
		// Remote sources use polling or explicit reloads.
	case err != nil:
		store.logError("watch tls certificate sources failed", "error", err)
	default:
		store.watcher = watcher
		store.watchIndex = watchIndex
		store.wg.Go(func() {
			store.watchLoop(storeCtx)
		})
	}

	if store.pollInterval > 0 {
		for _, id := range store.order {
			store.wg.Go(func() {
				store.pollLoop(storeCtx, id)
			})
		}
	}

	return store, nil
}

func normalizeCertificateSource(source CertificateSource) (CertificateSource, error) {
	source.ID = strings.TrimSpace(source.ID)
	certificate, err := normalizeTLSLocation(source.Certificate)
	if err != nil {
		return CertificateSource{}, fmt.Errorf("normalize tls certificate %q location: %w", source.ID, err)
	}
	privateKey, err := normalizeTLSLocation(source.PrivateKey)
	if err != nil {
		return CertificateSource{}, fmt.Errorf("normalize tls certificate %q private key location: %w", source.ID, err)
	}
	source.Certificate = certificate
	source.PrivateKey = privateKey
	return source, nil
}

func effectiveAdapters(config Config, options storeOptions) []Adapter {
	if options.disableDefaultAdapters {
		return append([]Adapter(nil), options.adapters...)
	}
	defaults := []Adapter{
		fileadapter.New(),
		web.New(web.Options{
			AllowInsecure: config.AllowInsecureHTTP,
			Client:        options.httpClient,
		}),
		execadapter.New(execadapter.Options{}),
		k8sadapter.New(k8sadapter.Options{}),
	}

	provided := make(map[string]struct{})
	for _, adapter := range options.adapters {
		for _, scheme := range normalizedAdapterSchemes(adapter) {
			provided[scheme] = struct{}{}
		}
	}
	adapters := make([]Adapter, 0, len(defaults)+len(options.adapters))
	for _, adapter := range defaults {
		if !claimsAnyScheme(adapter, provided) {
			adapters = append(adapters, adapter)
		}
	}
	return append(adapters, options.adapters...)
}

func normalizedAdapterSchemes(adapter Adapter) []string {
	if isNilAdapter(adapter) {
		return nil
	}
	schemes := adapter.Schemes()
	normalized := make([]string, 0, len(schemes))
	for _, scheme := range schemes {
		normalized = append(normalized, strings.ToLower(strings.TrimSpace(scheme)))
	}
	return normalized
}

func claimsAnyScheme(adapter Adapter, schemes map[string]struct{}) bool {
	for _, scheme := range normalizedAdapterSchemes(adapter) {
		if _, exists := schemes[scheme]; exists {
			return true
		}
	}
	return false
}

// GetCertificate implements tls.Config.GetCertificate using the active SNI registry.
func (s *Store) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if s == nil {
		return nil, errors.New("tls certificate store is nil")
	}
	registry := s.registry.Load()
	if registry == nil || registry.defaultCertificate == nil {
		return nil, errors.New("tls certificates are not loaded")
	}
	if hello == nil {
		return &registry.defaultCertificate.certificate, nil
	}

	serverName := normalizeServerName(hello.ServerName)
	if serverName == "" {
		return &registry.defaultCertificate.certificate, nil
	}
	candidates := registry.exact[serverName]
	if len(candidates) == 0 {
		candidates = registry.wildcards[wildcardServerName(serverName)]
	}
	if len(candidates) == 0 {
		return &registry.defaultCertificate.certificate, nil
	}
	for _, candidate := range candidates {
		if err := hello.SupportsCertificate(&candidate.certificate); err == nil {
			return &candidate.certificate, nil
		}
	}
	// Match crypto/tls fallback behavior when the ClientHello cannot use any candidate.
	return &candidates[0].certificate, nil
}

// Status returns a stable, configuration-ordered view of all active certificates.
func (s *Store) Status() []CertificateStatus {
	if s == nil {
		return nil
	}
	registry := s.registry.Load()
	if registry == nil {
		return nil
	}
	statuses := make([]CertificateStatus, 0, len(s.order))
	for _, id := range s.order {
		snapshot := registry.byID[id]
		entry := s.entries[id]
		entry.statusMu.RLock()
		status := entry.status
		entry.statusMu.RUnlock()
		statuses = append(statuses, CertificateStatus{
			ID:          id,
			ServerNames: slices.Clone(snapshot.serverNames),
			Version:     snapshot.version,
			NotAfter:    snapshot.notAfter,
			LastReload:  status.lastReload,
			LastError:   status.lastError,
		})
	}
	return statuses
}

// Close stops file watching and polling.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		s.cancel()
		if s.watcher != nil {
			s.closeErr = s.watcher.Close()
		}
		s.wg.Wait()
	})
	return s.closeErr
}

func (e *certificateEntry) recordSuccess(at time.Time) {
	e.statusMu.Lock()
	e.status.lastReload = at
	e.status.lastError = nil
	e.statusMu.Unlock()
}

func (e *certificateEntry) recordFailure(err error) {
	e.statusMu.Lock()
	e.status.lastError = err
	e.statusMu.Unlock()
}
