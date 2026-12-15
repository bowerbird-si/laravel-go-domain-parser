package domainparser

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Official upstream list URIs (PHP: Pdp\ResourceUri).
const (
	// PublicSuffixListURI is the canonical Mozilla Public Suffix List URL
	// (PHP: ResourceUri::PUBLIC_SUFFIX_LIST_URI).
	PublicSuffixListURI = "https://publicsuffix.org/list/public_suffix_list.dat"

	// TopLevelDomainListURI is the canonical IANA Root Zone TLD list URL
	// (PHP: ResourceUri::TOP_LEVEL_DOMAIN_LIST_URI).
	TopLevelDomainListURI = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"
)

// DefaultHTTPTimeout is the default timeout used by HTTP list clients.
const DefaultHTTPTimeout = 15 * time.Second

// Cache is a minimal byte cache interface for storing raw PSL and IANA list payloads
// (PHP: PSR-16 CacheInterface / Pdp\Storage\PublicSuffixListCache).
type Cache interface {
	// Get retrieves a cached payload by key. Returns (nil, false, nil) on a cache miss.
	Get(ctx context.Context, key string) ([]byte, bool, error)
	// Set stores a payload by key with the given TTL (0 means backend default).
	Set(ctx context.Context, key string, value []byte, ttl time.Duration) error
	// Delete removes a cached entry by key.
	Delete(ctx context.Context, key string) error
}

// HTTPDoer executes an HTTP request (satisfied by *http.Client).
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

// ClientOption configures RulesClient, TopLevelDomainsClient, and StorageFactory.
type ClientOption func(*clientConfig)

type clientConfig struct {
	httpClient HTTPDoer
	timeout    time.Duration
	maxBytes   int64
	allowHTTP  bool
	userAgent  string
}

func resolveClientConfig(opts []ClientOption) clientConfig {
	cfg := clientConfig{
		timeout:   DefaultHTTPTimeout,
		maxBytes:  DefaultMaxListBytes,
		userAgent: "laravel-go-domain-parser/" + Version,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.timeout <= 0 {
		cfg.timeout = DefaultHTTPTimeout
	}
	if cfg.maxBytes <= 0 {
		cfg.maxBytes = DefaultMaxListBytes
	}
	if cfg.maxBytes > MaxAllowedListBytes {
		cfg.maxBytes = MaxAllowedListBytes
	}
	if cfg.httpClient == nil {
		cfg.httpClient = &http.Client{
			Timeout: cfg.timeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return errors.New("HTTP redirects are disabled when fetching domain lists")
			},
		}
	}
	return cfg
}

// WithHTTPClient supplies a custom HTTP client (such as an *http.Client with a custom transport).
func WithHTTPClient(client HTTPDoer) ClientOption {
	return func(cfg *clientConfig) {
		cfg.httpClient = client
	}
}

// WithHTTPTimeout sets the timeout on the default HTTP client.
func WithHTTPTimeout(d time.Duration) ClientOption {
	return func(cfg *clientConfig) {
		if d > 0 {
			cfg.timeout = d
		}
	}
}

// WithClientMaxBytes sets the maximum response body size accepted when fetching a list.
func WithClientMaxBytes(limit int64) ClientOption {
	return func(cfg *clientConfig) {
		if limit > 0 {
			cfg.maxBytes = limit
		}
	}
}

// WithAllowHTTP permits plain http:// URLs (disabled by default; intended for local tests).
func WithAllowHTTP(allow bool) ClientOption {
	return func(cfg *clientConfig) {
		cfg.allowHTTP = allow
	}
}

// WithUserAgent sets the User-Agent header sent when fetching remote lists.
func WithUserAgent(ua string) ClientOption {
	return func(cfg *clientConfig) {
		if ua != "" {
			cfg.userAgent = ua
		}
	}
}

func redactURI(rawURI string) string {
	u, err := url.Parse(rawURI)
	if err != nil {
		return "<invalid-uri>"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func fetchListBytes(ctx context.Context, cfg clientConfig, rawURI string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	safeURI := redactURI(rawURI)
	parsed, err := url.Parse(rawURI)
	if err != nil || parsed.Host == "" {
		return nil, &LoadError{
			Category: ErrUnableToLoadResource,
			Cause:    ErrInvalidURI,
			Source:   safeURI,
			Message:  fmt.Sprintf("invalid URI %q", safeURI),
			Err:      err,
		}
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && !(cfg.allowHTTP && scheme == "http") {
		return nil, &LoadError{
			Category: ErrUnableToLoadResource,
			Cause:    ErrInvalidURI,
			Source:   safeURI,
			Message:  fmt.Sprintf("URI %q must use https scheme", safeURI),
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURI, nil)
	if err != nil {
		return nil, &LoadError{
			Category: ErrUnableToLoadResource,
			Cause:    ErrInvalidURI,
			Source:   safeURI,
			Message:  fmt.Sprintf("failed to build request for %q", safeURI),
			Err:      err,
		}
	}
	if cfg.userAgent != "" {
		req.Header.Set("User-Agent", cfg.userAgent)
	}

	resp, err := cfg.httpClient.Do(req)
	if err != nil {
		return nil, &LoadError{
			Category: ErrUnableToLoadResource,
			Cause:    ErrUnavailableService,
			Source:   safeURI,
			Message:  fmt.Sprintf("could not access URI %q", safeURI),
			Err:      err,
		}
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return nil, &LoadError{
			Category:   ErrUnableToLoadResource,
			Cause:      ErrUnexpectedStatusCode,
			Source:     safeURI,
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("invalid response status %d from URI %q", resp.StatusCode, safeURI),
		}
	}

	return readBounded(resp.Body, cfg.maxBytes, safeURI)
}

// RulesClient fetches and parses Public Suffix Lists over HTTP
// (PHP: Pdp\Storage\PublicSuffixListPsr18Client).
type RulesClient struct {
	cfg clientConfig
}

// NewRulesClient constructs a bounded HTTP client for fetching Public Suffix Lists.
func NewRulesClient(opts ...ClientOption) *RulesClient {
	return &RulesClient{cfg: resolveClientConfig(opts)}
}

// Get fetches and parses a Public Suffix List from uri (PHP: PublicSuffixListClient::get).
func (c *RulesClient) Get(ctx context.Context, uri string) (*Rules, error) {
	raw, err := c.fetchRaw(ctx, uri)
	if err != nil {
		return nil, err
	}
	return parseRulesBytes(raw)
}

func (c *RulesClient) fetchRaw(ctx context.Context, uri string) ([]byte, error) {
	return fetchListBytes(ctx, c.cfg, uri)
}

// TopLevelDomainsClient fetches and parses IANA Root Zone TLD lists over HTTP
// (PHP: Pdp\Storage\TopLevelDomainListPsr18Client).
type TopLevelDomainsClient struct {
	cfg clientConfig
}

// NewTopLevelDomainsClient constructs a bounded HTTP client for fetching IANA TLD lists.
func NewTopLevelDomainsClient(opts ...ClientOption) *TopLevelDomainsClient {
	return &TopLevelDomainsClient{cfg: resolveClientConfig(opts)}
}

// Get fetches and parses an IANA TLD list from uri (PHP: TopLevelDomainListClient::get).
func (c *TopLevelDomainsClient) Get(ctx context.Context, uri string) (*TopLevelDomains, error) {
	raw, err := c.fetchRaw(ctx, uri)
	if err != nil {
		return nil, err
	}
	return parseTopLevelDomainsBytes(raw)
}

func (c *TopLevelDomainsClient) fetchRaw(ctx context.Context, uri string) ([]byte, error) {
	return fetchListBytes(ctx, c.cfg, uri)
}

func storageCacheKey(prefix, uri string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(uri)))
	return prefix + hex.EncodeToString(sum[:])
}

// RulesStorage retrieves, validates, and caches Public Suffix Lists
// (PHP: Pdp\Storage\RulesStorage).
type RulesStorage struct {
	cache  Cache
	client *RulesClient
	prefix string
	ttl    time.Duration
}

// NewRulesStorage creates a cache-backed Public Suffix List storage.
func NewRulesStorage(cache Cache, client *RulesClient, prefix string, ttl time.Duration) *RulesStorage {
	if client == nil {
		client = NewRulesClient()
	}
	return &RulesStorage{
		cache:  cache,
		client: client,
		prefix: prefix,
		ttl:    ttl,
	}
}

// Get returns the Public Suffix List for uri, reading from cache first and falling back
// to HTTP fetch on miss or corrupt cached payload (PHP: RulesStorage::get).
func (s *RulesStorage) Get(ctx context.Context, uri string) (*Rules, error) {
	key := storageCacheKey(s.prefix, uri)
	if s.cache != nil {
		if raw, ok, err := s.cache.Get(ctx, key); err == nil && ok {
			if int64(len(raw)) <= s.client.cfg.maxBytes {
				if parsed, parseErr := parseRulesBytes(raw); parseErr == nil {
					return parsed, nil
				}
			}
			// Corrupt or oversized cache entry: purge and refetch, matching PHP Psr16Cache::fetch.
			_ = s.cache.Delete(ctx, key)
		}
	}
	return s.Refresh(ctx, uri)
}

// Refresh fetches a fresh Public Suffix List from uri, validates it before updating the cache,
// and returns the parsed Rules.
func (s *RulesStorage) Refresh(ctx context.Context, uri string) (*Rules, error) {
	raw, err := s.client.fetchRaw(ctx, uri)
	if err != nil {
		return nil, err
	}
	parsed, err := parseRulesBytes(raw)
	if err != nil {
		return nil, err
	}
	if s.cache != nil {
		_ = s.cache.Set(ctx, storageCacheKey(s.prefix, uri), raw, s.ttl)
	}
	return parsed, nil
}

// Delete removes the cached Public Suffix List entry for uri (PHP: RulesStorage::delete).
func (s *RulesStorage) Delete(ctx context.Context, uri string) error {
	if s.cache == nil {
		return nil
	}
	return s.cache.Delete(ctx, storageCacheKey(s.prefix, uri))
}

// TopLevelDomainsStorage retrieves, validates, and caches IANA Root Zone TLD lists
// (PHP: Pdp\Storage\TopLevelDomainsStorage).
type TopLevelDomainsStorage struct {
	cache  Cache
	client *TopLevelDomainsClient
	prefix string
	ttl    time.Duration
}

// NewTopLevelDomainsStorage creates a cache-backed IANA TLD list storage.
func NewTopLevelDomainsStorage(cache Cache, client *TopLevelDomainsClient, prefix string, ttl time.Duration) *TopLevelDomainsStorage {
	if client == nil {
		client = NewTopLevelDomainsClient()
	}
	return &TopLevelDomainsStorage{
		cache:  cache,
		client: client,
		prefix: prefix,
		ttl:    ttl,
	}
}

// Get returns the IANA TLD list for uri, reading from cache first and falling back
// to HTTP fetch on miss or corrupt cached payload (PHP: TopLevelDomainsStorage::get).
func (s *TopLevelDomainsStorage) Get(ctx context.Context, uri string) (*TopLevelDomains, error) {
	key := storageCacheKey(s.prefix, uri)
	if s.cache != nil {
		if raw, ok, err := s.cache.Get(ctx, key); err == nil && ok {
			if int64(len(raw)) <= s.client.cfg.maxBytes {
				if parsed, parseErr := parseTopLevelDomainsBytes(raw); parseErr == nil {
					return parsed, nil
				}
			}
			_ = s.cache.Delete(ctx, key)
		}
	}
	return s.Refresh(ctx, uri)
}

// Refresh fetches a fresh IANA TLD list from uri, validates it before updating the cache,
// and returns the parsed TopLevelDomains.
func (s *TopLevelDomainsStorage) Refresh(ctx context.Context, uri string) (*TopLevelDomains, error) {
	raw, err := s.client.fetchRaw(ctx, uri)
	if err != nil {
		return nil, err
	}
	parsed, err := parseTopLevelDomainsBytes(raw)
	if err != nil {
		return nil, err
	}
	if s.cache != nil {
		_ = s.cache.Set(ctx, storageCacheKey(s.prefix, uri), raw, s.ttl)
	}
	return parsed, nil
}

// Delete removes the cached IANA TLD list entry for uri (PHP: TopLevelDomainsStorage::delete).
func (s *TopLevelDomainsStorage) Delete(ctx context.Context, uri string) error {
	if s.cache == nil {
		return nil
	}
	return s.cache.Delete(ctx, storageCacheKey(s.prefix, uri))
}

// StorageFactory constructs cache-backed PSL and IANA storages sharing one Cache and HTTP config
// (PHP: Pdp\Storage\PsrStorageFactory).
type StorageFactory struct {
	cache Cache
	opts  []ClientOption
}

// NewStorageFactory creates a StorageFactory backed by cache and optional HTTP client options.
func NewStorageFactory(cache Cache, opts ...ClientOption) *StorageFactory {
	copied := make([]ClientOption, len(opts))
	copy(copied, opts)
	return &StorageFactory{cache: cache, opts: copied}
}

// CreatePublicSuffixListStorage creates a RulesStorage with the given cache key prefix and TTL
// (PHP: PsrStorageFactory::createPublicSuffixListStorage).
func (f *StorageFactory) CreatePublicSuffixListStorage(cachePrefix string, cacheTTL time.Duration) *RulesStorage {
	return NewRulesStorage(f.cache, NewRulesClient(f.opts...), cachePrefix, cacheTTL)
}

// CreateTopLevelDomainListStorage creates a TopLevelDomainsStorage with the given cache key prefix
// and TTL (PHP: PsrStorageFactory::createTopLevelDomainListStorage).
func (f *StorageFactory) CreateTopLevelDomainListStorage(cachePrefix string, cacheTTL time.Duration) *TopLevelDomainsStorage {
	return NewTopLevelDomainsStorage(f.cache, NewTopLevelDomainsClient(f.opts...), cachePrefix, cacheTTL)
}
