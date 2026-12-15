package laraveldomainparser

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	domainparser "github.com/bowerbird-si/laravel-go-domain-parser"
)

// Service manages loading, caching, and refreshing Public Suffix List and IANA Root Zone TLD
// snapshots for a Laravel for Go application. All methods are safe for concurrent use.
type Service struct {
	cfg        Config
	rulesStore *domainparser.RulesStorage
	tldsStore  *domainparser.TopLevelDomainsStorage

	mu               sync.RWMutex
	rules            *domainparser.Rules
	rulesAt          time.Time
	tlds             *domainparser.TopLevelDomains
	tldsAt           time.Time
	rulesRefreshLock sync.Mutex
	tldsRefreshLock  sync.Mutex
}

// NewService constructs a validated Service directly (useful in standalone tests or scripts).
func NewService(cfg Config) (*Service, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if len(cfg.CacheHMACKey) > 0 {
		cfg.CacheHMACKey = bytes.Clone(cfg.CacheHMACKey)
	}

	clientOpts := []domainparser.ClientOption{
		domainparser.WithHTTPTimeout(cfg.HTTPTimeout),
		domainparser.WithClientMaxBytes(cfg.MaxListBytes),
		domainparser.WithAllowHTTP(cfg.AllowHTTP),
		domainparser.WithClientRequirePrivateSection(cfg.RequireCompletePSL),
	}
	if len(cfg.CacheHMACKey) > 0 {
		clientOpts = append(clientOpts, domainparser.WithCacheHMACKey(cfg.CacheHMACKey))
	}
	if cfg.HTTPTransport != nil {
		clientOpts = append(clientOpts, domainparser.WithHTTPTransport(cfg.HTTPTransport))
	}
	if cfg.HTTPClient != nil {
		clientOpts = append(clientOpts, domainparser.WithHTTPClient(cfg.HTTPClient))
	}

	var cacheBackend domainparser.Cache
	if cfg.Cache != nil {
		cacheBackend = cfg.Cache
	} else if cfg.CacheEnabled {
		cacheBackend = &laravelCacheBridge{
			store:    cfg.CacheStore,
			maxBytes: cfg.MaxListBytes,
		}
	}

	factory := domainparser.NewStorageFactory(cacheBackend, clientOpts...)
	return &Service{
		cfg:        cfg,
		rulesStore: factory.CreatePublicSuffixListStorage(cfg.CachePrefix+"psl:", cfg.CacheTTL),
		tldsStore:  factory.CreateTopLevelDomainListStorage(cfg.CachePrefix+"tld:", cfg.CacheTTL),
	}, nil
}

// Config returns a copy of the service's validated configuration.
func (s *Service) Config() Config {
	out := s.cfg
	if len(out.CacheHMACKey) > 0 {
		out.CacheHMACKey = bytes.Clone(out.CacheHMACKey)
	}
	return out
}

// Rules returns the active Public Suffix List, loading from local file, cache/HTTP storage,
// or the bundled snapshot fallback according to Config. When an already-loaded snapshot expires
// and reloading fails, the last-known-good snapshot is preserved rather than rolling back to
// an older bundled copy.
func (s *Service) Rules(ctx context.Context) (*domainparser.Rules, error) {
	if cached := s.cachedRules(); cached != nil {
		return cached, nil
	}

	s.rulesRefreshLock.Lock()
	defer s.rulesRefreshLock.Unlock()

	if cached := s.cachedRules(); cached != nil {
		return cached, nil
	}

	previous := s.lastRules()
	rules, err := s.loadRules(ctx, false)
	if err != nil {
		if previous != nil {
			return previous, nil
		}
		if s.allowBundledFallback(s.cfg.PublicSuffixListPath) {
			bundled, berr := domainparser.BundledRules()
			if berr == nil {
				s.storeRulesInMemory(bundled)
				return bundled, nil
			}
		}
		return nil, err
	}
	s.storeRulesInMemory(rules)
	return rules, nil
}

// RefreshRules forces a fresh reload of the Public Suffix List from local disk or remote HTTP
// and updates both the shared cache and in-memory snapshot only after parsing succeeds.
func (s *Service) RefreshRules(ctx context.Context) (*domainparser.Rules, error) {
	s.rulesRefreshLock.Lock()
	defer s.rulesRefreshLock.Unlock()

	rules, err := s.loadRules(ctx, true)
	if err != nil {
		return nil, err
	}
	s.storeRulesInMemory(rules)
	return rules, nil
}

// TopLevelDomains returns the active IANA Root Zone TLD list, loading from local file,
// cache/HTTP storage, or the bundled snapshot fallback according to Config. When an
// already-loaded snapshot expires and reloading fails, the last-known-good snapshot is
// preserved rather than rolling back to an older bundled copy.
func (s *Service) TopLevelDomains(ctx context.Context) (*domainparser.TopLevelDomains, error) {
	if cached := s.cachedTLDs(); cached != nil {
		return cached, nil
	}

	s.tldsRefreshLock.Lock()
	defer s.tldsRefreshLock.Unlock()

	if cached := s.cachedTLDs(); cached != nil {
		return cached, nil
	}

	previous := s.lastTLDs()
	tlds, err := s.loadTLDs(ctx, false)
	if err != nil {
		if previous != nil {
			return previous, nil
		}
		if s.allowBundledFallback(s.cfg.TopLevelDomainListPath) {
			bundled, berr := domainparser.BundledTopLevelDomains()
			if berr == nil {
				s.storeTLDsInMemory(bundled)
				return bundled, nil
			}
		}
		return nil, err
	}
	s.storeTLDsInMemory(tlds)
	return tlds, nil
}

// RefreshTopLevelDomains forces a fresh reload of the IANA TLD list and updates both
// the shared cache and in-memory snapshot only after parsing succeeds.
func (s *Service) RefreshTopLevelDomains(ctx context.Context) (*domainparser.TopLevelDomains, error) {
	s.tldsRefreshLock.Lock()
	defer s.tldsRefreshLock.Unlock()

	tlds, err := s.loadTLDs(ctx, true)
	if err != nil {
		return nil, err
	}
	s.storeTLDsInMemory(tlds)
	return tlds, nil
}

// Refresh forces a reload of both the Public Suffix List and the IANA Root Zone TLD list.
func (s *Service) Refresh(ctx context.Context) error {
	var errs []error
	if _, err := s.RefreshRules(ctx); err != nil {
		errs = append(errs, fmt.Errorf("public suffix list: %w", err))
	}
	if _, err := s.RefreshTopLevelDomains(ctx); err != nil {
		errs = append(errs, fmt.Errorf("top-level domain list: %w", err))
	}
	return errors.Join(errs...)
}

// Forget removes both lists from the cache backend and clears the in-memory cache.
func (s *Service) Forget(ctx context.Context) error {
	s.rulesRefreshLock.Lock()
	defer s.rulesRefreshLock.Unlock()
	s.tldsRefreshLock.Lock()
	defer s.tldsRefreshLock.Unlock()

	s.mu.Lock()
	s.rules = nil
	s.rulesAt = time.Time{}
	s.tlds = nil
	s.tldsAt = time.Time{}
	s.mu.Unlock()

	var errs []error
	if s.cfg.PublicSuffixListPath == "" {
		if err := s.rulesStore.Delete(ctx, s.cfg.PublicSuffixListURI); err != nil {
			errs = append(errs, err)
		}
	}
	if s.cfg.TopLevelDomainListPath == "" {
		if err := s.tldsStore.Delete(ctx, s.cfg.TopLevelDomainListURI); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Resolve resolves host against the active Public Suffix List.
func (s *Service) Resolve(ctx context.Context, host string) (domainparser.ResolvedDomain, error) {
	rules, err := s.Rules(ctx)
	if err != nil {
		return domainparser.ResolvedDomain{}, err
	}
	return rules.Resolve(host), nil
}

// GetCookieDomain resolves host in strict cookie-domain mode against the active PSL.
func (s *Service) GetCookieDomain(ctx context.Context, host string) (domainparser.ResolvedDomain, error) {
	rules, err := s.Rules(ctx)
	if err != nil {
		return domainparser.ResolvedDomain{}, err
	}
	return rules.GetCookieDomain(host)
}

// GetICANNDomain resolves host strictly against the ICANN section of the active PSL.
func (s *Service) GetICANNDomain(ctx context.Context, host string) (domainparser.ResolvedDomain, error) {
	rules, err := s.Rules(ctx)
	if err != nil {
		return domainparser.ResolvedDomain{}, err
	}
	return rules.GetICANNDomain(host)
}

// GetPrivateDomain resolves host strictly against the PRIVATE section of the active PSL.
func (s *Service) GetPrivateDomain(ctx context.Context, host string) (domainparser.ResolvedDomain, error) {
	rules, err := s.Rules(ctx)
	if err != nil {
		return domainparser.ResolvedDomain{}, err
	}
	return rules.GetPrivateDomain(host)
}

// GetIANADomain resolves host strictly against the active IANA Root Zone TLD list.
func (s *Service) GetIANADomain(ctx context.Context, host string) (domainparser.ResolvedDomain, error) {
	tlds, err := s.TopLevelDomains(ctx)
	if err != nil {
		return domainparser.ResolvedDomain{}, err
	}
	return tlds.GetIANADomain(host)
}

func (s *Service) allowBundledFallback(localPath string) bool {
	if localPath != "" {
		return s.cfg.UseBundledFallbackForLocalPath
	}
	return s.cfg.UseBundledFallback
}

func (s *Service) lastRules() *domainparser.Rules {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.rules
}

func (s *Service) lastTLDs() *domainparser.TopLevelDomains {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.tlds
}

func (s *Service) cachedRules() *domainparser.Rules {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.rules == nil {
		return nil
	}
	if s.cfg.RefreshInterval > 0 && time.Since(s.rulesAt) >= s.cfg.RefreshInterval {
		return nil
	}
	return s.rules
}

func (s *Service) cachedTLDs() *domainparser.TopLevelDomains {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.tlds == nil {
		return nil
	}
	if s.cfg.RefreshInterval > 0 && time.Since(s.tldsAt) >= s.cfg.RefreshInterval {
		return nil
	}
	return s.tlds
}

func (s *Service) storeRulesInMemory(rules *domainparser.Rules) {
	s.mu.Lock()
	s.rules = rules
	s.rulesAt = time.Now()
	s.mu.Unlock()
}

func (s *Service) storeTLDsInMemory(tlds *domainparser.TopLevelDomains) {
	s.mu.Lock()
	s.tlds = tlds
	s.tldsAt = time.Now()
	s.mu.Unlock()
}

func (s *Service) loadRules(ctx context.Context, forceRefresh bool) (*domainparser.Rules, error) {
	if s.cfg.PublicSuffixListPath != "" {
		return domainparser.RulesFromFile(
			s.cfg.PublicSuffixListPath,
			domainparser.WithMaxListBytes(s.cfg.MaxListBytes),
			domainparser.WithRequirePrivateSection(s.cfg.RequireCompletePSL),
		)
	}
	if forceRefresh {
		return s.rulesStore.Refresh(ctx, s.cfg.PublicSuffixListURI)
	}
	return s.rulesStore.Get(ctx, s.cfg.PublicSuffixListURI)
}

func (s *Service) loadTLDs(ctx context.Context, forceRefresh bool) (*domainparser.TopLevelDomains, error) {
	if s.cfg.TopLevelDomainListPath != "" {
		return domainparser.TopLevelDomainsFromFile(s.cfg.TopLevelDomainListPath, domainparser.WithMaxListBytes(s.cfg.MaxListBytes))
	}
	if forceRefresh {
		return s.tldsStore.Refresh(ctx, s.cfg.TopLevelDomainListURI)
	}
	return s.tldsStore.Get(ctx, s.cfg.TopLevelDomainListURI)
}
