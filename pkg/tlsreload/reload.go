package tlsreload

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	locationpkg "github.com/lwmacct/260614-go-pkg-tlsreload/pkg/internal/location"
)

var errNoLocalWatchSources = errors.New("tls reload has no local file sources to watch")

var newFSNotifyWatcher = fsnotify.NewWatcher

// Reload refreshes the selected certificate IDs. With no IDs, it refreshes all certificates.
func (s *Store) Reload(ctx context.Context, ids ...string) error {
	if s == nil {
		return errors.New("tls certificate store is nil")
	}
	selected, err := s.selectCertificateIDs(ids)
	if err != nil {
		return err
	}
	return s.reloadMany(ctx, selected, true)
}

// ReloadAll refreshes every configured certificate.
func (s *Store) ReloadAll(ctx context.Context) error {
	return s.Reload(ctx)
}

func (s *Store) selectCertificateIDs(ids []string) ([]string, error) {
	if len(ids) == 0 {
		return slices.Clone(s.order), nil
	}
	selected := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, value := range ids {
		id := strings.TrimSpace(value)
		if _, exists := s.entries[id]; !exists {
			return nil, fmt.Errorf("tls certificate %q is not configured", id)
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		selected = append(selected, id)
	}
	return selected, nil
}

func (s *Store) reloadMany(ctx context.Context, ids []string, force bool) error {
	reloadErrors := make([]error, len(ids))
	var waitGroup sync.WaitGroup
	for index, id := range ids {
		waitGroup.Go(func() {
			reloadErrors[index] = s.reloadOne(ctx, id, force)
		})
	}
	waitGroup.Wait()
	return errors.Join(reloadErrors...)
}

func (s *Store) reloadOne(ctx context.Context, id string, force bool) error {
	entry := s.entries[id]
	entry.reloadMu.Lock()
	defer entry.reloadMu.Unlock()

	loadCtx, cancel := s.withReloadTimeout(ctx)
	defer cancel()
	next, err := s.loadCertificate(loadCtx, entry)
	if err != nil {
		entry.recordFailure(err)
		return fmt.Errorf("reload tls certificate %q: %w", id, err)
	}

	current := s.registry.Load()
	if !force && current != nil && current.byID[id].version == next.version {
		entry.recordSuccess(time.Now())
		return nil
	}
	if err := s.commitCertificate(next); err != nil {
		entry.recordFailure(err)
		return fmt.Errorf("reload tls certificate %q: %w", id, err)
	}

	loadedAt := time.Now()
	entry.recordSuccess(loadedAt)
	s.logInfo("tls certificate loaded", entry,
		"version", next.version,
		"server_names", next.serverNames,
		"not_after", next.notAfter,
	)
	return nil
}

func (s *Store) withReloadTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if s.reloadTimeout <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, s.reloadTimeout)
}

func (s *Store) loadCertificate(ctx context.Context, entry *certificateEntry) (*certificateSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	certPEM, keyPEM, err := readTLSLocations(
		ctx,
		entry.source.Certificate,
		entry.source.PrivateKey,
		s.loaderOptions,
	)
	if err != nil {
		return nil, err
	}

	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse tls key pair: %w", err)
	}
	if len(certificate.Certificate) == 0 {
		return nil, errors.New("tls certificate chain is empty")
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse tls leaf certificate: %w", err)
	}
	certificate.Leaf = leaf

	return &certificateSnapshot{
		id:          entry.source.ID,
		certificate: certificate,
		serverNames: certificateServerNames(leaf),
		version:     tlsMaterialVersion(certPEM, keyPEM),
		notAfter:    leaf.NotAfter,
	}, nil
}

func (s *Store) commitCertificate(next *certificateSnapshot) error {
	s.commitMu.Lock()
	defer s.commitMu.Unlock()

	current := s.registry.Load()
	if current == nil {
		return errors.New("tls certificate registry is not loaded")
	}
	certificates := make(map[string]*certificateSnapshot, len(current.byID))
	maps.Copy(certificates, current.byID)
	certificates[next.id] = next

	registry, err := buildRegistry(s.defaultID, s.order, certificates)
	if err != nil {
		return err
	}
	s.registry.Store(registry)
	return nil
}

func buildRegistry(defaultID string, order []string, certificates map[string]*certificateSnapshot) (*registrySnapshot, error) {
	defaultCertificate := certificates[defaultID]
	if defaultCertificate == nil {
		return nil, fmt.Errorf("tls default certificate %q is not loaded", defaultID)
	}

	registry := &registrySnapshot{
		defaultCertificate: defaultCertificate,
		byID:               make(map[string]*certificateSnapshot, len(certificates)),
		exact:              make(map[string][]*certificateSnapshot),
		wildcards:          make(map[string][]*certificateSnapshot),
	}
	for _, id := range order {
		certificate := certificates[id]
		if certificate == nil {
			return nil, fmt.Errorf("tls certificate %q is not loaded", id)
		}
		if id != defaultID && len(certificate.serverNames) == 0 {
			return nil, fmt.Errorf("tls certificate %q has no DNS subject alternative names", id)
		}
		registry.byID[id] = certificate
		for _, serverName := range certificate.serverNames {
			if strings.HasPrefix(serverName, "*.") {
				registry.wildcards[serverName] = append(registry.wildcards[serverName], certificate)
				continue
			}
			registry.exact[serverName] = append(registry.exact[serverName], certificate)
		}
	}
	return registry, nil
}

func certificateServerNames(leaf *x509.Certificate) []string {
	serverNames := make([]string, 0, len(leaf.DNSNames))
	seen := make(map[string]struct{}, len(leaf.DNSNames))
	for _, value := range leaf.DNSNames {
		serverName := normalizeServerName(value)
		if serverName == "" {
			continue
		}
		if _, exists := seen[serverName]; exists {
			continue
		}
		seen[serverName] = struct{}{}
		serverNames = append(serverNames, serverName)
	}
	return serverNames
}

func normalizeServerName(value string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(value)), ".")
}

func wildcardServerName(serverName string) string {
	if strings.Contains(serverName, "*") {
		return ""
	}
	_, suffix, found := strings.Cut(serverName, ".")
	if !found {
		return ""
	}
	return "*." + suffix
}

func (s *Store) newWatcher() (*fsnotify.Watcher, map[string][]string, error) {
	watchIndex := make(map[string][]string)
	watchDirs := make(map[string]struct{})
	for _, id := range s.order {
		entry := s.entries[id]
		for _, location := range []string{entry.source.Certificate, entry.source.PrivateKey} {
			scheme := locationpkg.Scheme(location)
			adapter := s.loaderOptions.adapters[scheme]
			watcherAdapter, ok := adapter.(Watcher)
			if !ok {
				continue
			}
			paths, err := watcherAdapter.WatchPaths(location)
			if err != nil {
				return nil, nil, fmt.Errorf("resolve watch paths for tls certificate %q: %w", id, err)
			}
			for _, path := range paths {
				canonical := canonicalWatchPath(path)
				if !slices.Contains(watchIndex[canonical], id) {
					watchIndex[canonical] = append(watchIndex[canonical], id)
				}
				watchDirs[filepath.Dir(canonical)] = struct{}{}
			}
		}
	}
	if len(watchIndex) == 0 {
		return nil, nil, errNoLocalWatchSources
	}

	watcher, err := newFSNotifyWatcher()
	if err != nil {
		return nil, nil, err
	}
	for dir := range watchDirs {
		if err := watcher.Add(dir); err != nil {
			_ = watcher.Close()
			return nil, nil, fmt.Errorf("watch tls directory %q: %w", dir, err)
		}
	}
	return watcher, watchIndex, nil
}

func (s *Store) watchLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-s.watcher.Events:
			if !ok {
				return
			}
			if !event.Has(fsnotify.Write) &&
				!event.Has(fsnotify.Create) &&
				!event.Has(fsnotify.Rename) &&
				!event.Has(fsnotify.Remove) {
				continue
			}
			ids := s.watchIndex[canonicalWatchPath(event.Name)]
			if len(ids) == 0 {
				continue
			}
			if err := s.reloadMany(ctx, ids, false); err != nil {
				s.logError("reload tls certificate from file event failed", "event", event.String(), "error", err)
			}
		case err, ok := <-s.watcher.Errors:
			if !ok {
				return
			}
			s.logError("watch tls certificate sources failed", "error", err)
		}
	}
}

func (s *Store) pollLoop(ctx context.Context, id string) {
	timer := time.NewTimer(s.jitteredPollInterval())
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if err := s.reloadOne(ctx, id, false); err != nil {
				s.logError("reload tls certificate from poll failed", "certificate_id", id, "error", err)
				retryInterval := s.retryInterval
				if retryInterval == 0 {
					retryInterval = s.jitteredPollInterval()
				}
				resetTimer(timer, retryInterval)
				continue
			}
			resetTimer(timer, s.jitteredPollInterval())
		}
	}
}

func canonicalWatchPath(path string) string {
	cleaned := filepath.Clean(path)
	absolute, err := filepath.Abs(cleaned)
	if err == nil {
		return absolute
	}
	return cleaned
}

func resetTimer(timer *time.Timer, duration time.Duration) {
	if timer != nil {
		timer.Reset(duration)
	}
}

func (s *Store) jitteredPollInterval() time.Duration {
	maxJitter := time.Duration(float64(s.pollInterval) * s.pollJitterRatio)
	if maxJitter <= 0 {
		return s.pollInterval
	}
	jitter, err := cryptorand.Int(cryptorand.Reader, big.NewInt(int64(maxJitter)+1))
	if err != nil {
		return s.pollInterval
	}
	return s.pollInterval - time.Duration(jitter.Int64())
}

func (s *Store) logInfo(message string, entry *certificateEntry, args ...any) {
	if s.logger == nil {
		return
	}
	args = append([]any{
		"certificate_id", entry.source.ID,
		"certificate", redactLocation(entry.source.Certificate),
		"private_key", redactLocation(entry.source.PrivateKey),
	}, args...)
	s.logger.Info(message, args...)
}

func (s *Store) logError(message string, args ...any) {
	if s.logger != nil {
		s.logger.Error(message, args...)
	}
}
