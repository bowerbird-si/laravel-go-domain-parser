package domainparser

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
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
	httpClient            HTTPDoer
	transport             http.RoundTripper
	timeout               time.Duration
	maxBytes              int64
	allowHTTP             bool
	requirePrivateSection bool
	cacheHMACKey          []byte
	userAgent             string
}

func refuseRedirect(_ *http.Request, _ []*http.Request) error {
	return errors.New("HTTP redirects are disabled when fetching domain lists")
}

func resolveClientConfig(opts []ClientOption) clientConfig {
	cfg := clientConfig{
		timeout:               DefaultHTTPTimeout,
		maxBytes:              DefaultMaxListBytes,
		requirePrivateSection: true,
		userAgent:             "laravel-go-domain-parser/" + Version,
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
			Transport:     cfg.transport,
			Timeout:       cfg.timeout,
			CheckRedirect: refuseRedirect,
		}
	} else if hc, ok := cfg.httpClient.(*http.Client); ok {
		// Clone *http.Client so redirect refusal and timeout are enforced even when a
		// caller supplied a custom *http.Client.
		cloned := *hc
		cloned.CheckRedirect = refuseRedirect
		if cloned.Timeout <= 0 || cloned.Timeout > cfg.timeout {
			cloned.Timeout = cfg.timeout
		}
		cfg.httpClient = &cloned
	}
	return cfg
}

// WithHTTPClient supplies a custom HTTP client. When an *http.Client is passed, it is shallow-cloned
// to preserve redirect refusal and timeout bounds. For custom TLS or proxy settings, prefer
// WithHTTPTransport so this package owns the *http.Client directly.
func WithHTTPClient(client HTTPDoer) ClientOption {
	return func(cfg *clientConfig) {
		cfg.httpClient = client
	}
}

// WithHTTPTransport configures the http.RoundTripper used by the package-owned *http.Client,
// retaining built-in timeout and redirect-refusal protections.
func WithHTTPTransport(rt http.RoundTripper) ClientOption {
	return func(cfg *clientConfig) {
		cfg.transport = rt
	}
}

// WithHTTPTimeout sets the per-request timeout for fetching remote lists.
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

// WithClientRequirePrivateSection requires fetched and cached Public Suffix Lists to include
// both closed ICANN and PRIVATE sections with at least one rule each.
func WithClientRequirePrivateSection(require bool) ClientOption {
	return func(cfg *clientConfig) {
		cfg.requirePrivateSection = require
	}
}

// WithCacheHMACKey enables HMAC-SHA256 authentication on cached list envelopes stored and
// read by RulesStorage and TopLevelDomainsStorage. Entries without a valid MAC are treated
// as corrupt and refetched.
func WithCacheHMACKey(key []byte) ClientOption {
	return func(cfg *clientConfig) {
		if len(key) > 0 {
			cfg.cacheHMACKey = slices.Clone(key)
		}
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

// RedactURI strips credentials (userinfo), query parameters, and fragments from a URI
// so error messages and logs never expose secrets embedded in a list URL.
func RedactURI(rawURI string) string {
	u, err := url.Parse(rawURI)
	if err != nil || u.Opaque != "" {
		return "<invalid-uri>"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

var embeddedURIRegexp = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>]+`)

func sanitizeTransportError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return err
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return &url.Error{
			Op:  urlErr.Op,
			URL: RedactURI(urlErr.URL),
			Err: sanitizeTransportError(urlErr.Err),
		}
	}
	msg := err.Error()
	if strings.Contains(msg, "Location header") {
		return errors.New("HTTP redirect Location header could not be parsed")
	}
	if strings.Contains(msg, "://") {
		redacted := embeddedURIRegexp.ReplaceAllStringFunc(msg, RedactURI)
		return errors.New(redacted)
	}
	return err
}

func fetchListBytes(ctx context.Context, cfg clientConfig, rawURI string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	safeURI := RedactURI(rawURI)
	parsed, err := url.Parse(rawURI)
	if err != nil || parsed.Host == "" {
		return nil, &LoadError{
			Category: ErrUnableToLoadResource,
			Cause:    ErrInvalidURI,
			Source:   safeURI,
			Message:  fmt.Sprintf("invalid URI %q", safeURI),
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

	reqCtx, cancel := context.WithTimeout(ctx, cfg.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURI, nil)
	if err != nil {
		return nil, &LoadError{
			Category: ErrUnableToLoadResource,
			Cause:    ErrInvalidURI,
			Source:   safeURI,
			Message:  fmt.Sprintf("failed to build request for %q", safeURI),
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
			Err:      sanitizeTransportError(err),
		}
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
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
	return c.parseRaw(raw)
}

func (c *RulesClient) fetchRaw(ctx context.Context, uri string) ([]byte, error) {
	return fetchListBytes(ctx, c.cfg, uri)
}

func (c *RulesClient) parseRaw(raw []byte) (*Rules, error) {
	return parseRulesBytesWithConfig(raw, loadConfig{
		maxBytes:              c.cfg.maxBytes,
		requirePrivateSection: c.cfg.requirePrivateSection,
	})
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

// storageCacheKey derives a fixed-length SHA-256 cache key normalizing only scheme and host
// to lowercase while preserving case-sensitive path and query components.
func storageCacheKey(prefix, rawURI string) string {
	canonical := rawURI
	if u, err := url.Parse(rawURI); err == nil && u.Host != "" {
		u.Scheme = strings.ToLower(u.Scheme)
		u.Host = strings.ToLower(u.Host)
		canonical = u.String()
	}
	sum := sha256.Sum256([]byte(canonical))
	return prefix + hex.EncodeToString(sum[:])
}

const cacheEnvelopePrefix = "pdp-hmac-v2:"

func sealCachePayload(key, cacheKey, payload []byte, now time.Time) []byte {
	if len(key) == 0 {
		return payload
	}
	ts := strconv.FormatInt(now.UTC().UnixNano(), 10)
	mac := computeCacheMAC(key, cacheKey, ts, payload)
	out := make([]byte, 0, len(cacheEnvelopePrefix)+len(ts)+1+64+1+len(payload))
	out = append(out, cacheEnvelopePrefix...)
	out = append(out, ts...)
	out = append(out, ':')
	out = append(out, mac...)
	out = append(out, '\n')
	out = append(out, payload...)
	return out
}

func openCachePayload(key, cacheKey, stored []byte, ttl time.Duration, now time.Time) ([]byte, bool) {
	if len(key) == 0 {
		return stored, true
	}
	if !bytes.HasPrefix(stored, []byte(cacheEnvelopePrefix)) {
		return nil, false
	}
	nl := bytes.IndexByte(stored, '\n')
	if nl <= len(cacheEnvelopePrefix) {
		return nil, false
	}
	header := string(stored[len(cacheEnvelopePrefix):nl])
	sep := strings.IndexByte(header, ':')
	if sep <= 0 || len(header)-sep-1 != 64 {
		return nil, false
	}
	tsStr := header[:sep]
	gotMAC := []byte(header[sep+1:])
	tsNano, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return nil, false
	}
	sealedAt := time.Unix(0, tsNano)
	// Enforce cache TTL freshness and reject implausibly future-dated envelopes (> 5m skew).
	if sealedAt.Sub(now) > 5*time.Minute {
		return nil, false
	}
	if ttl > 0 && now.Sub(sealedAt) > ttl {
		return nil, false
	}
	payload := stored[nl+1:]
	wantMAC := computeCacheMAC(key, cacheKey, tsStr, payload)
	if !hmac.Equal(gotMAC, wantMAC) {
		return nil, false
	}
	return payload, true
}

func computeCacheMAC(key, cacheKey []byte, ts string, payload []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(cacheKey)
	h.Write([]byte{0})
	h.Write([]byte(ts))
	h.Write([]byte{0})
	h.Write(payload)
	sum := h.Sum(nil)
	dst := make([]byte, hex.EncodedLen(len(sum)))
	hex.Encode(dst, sum)
	return dst
}

type keyLockEntry struct {
	mu   sync.Mutex
	refs int
}

type keyLocks struct {
	mu    sync.Mutex
	locks map[string]*keyLockEntry
}

func (k *keyLocks) lock(key string) func() {
	k.mu.Lock()
	if k.locks == nil {
		k.locks = make(map[string]*keyLockEntry)
	}
	entry, ok := k.locks[key]
	if !ok {
		entry = &keyLockEntry{}
		k.locks[key] = entry
	}
	entry.refs++
	k.mu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		k.mu.Lock()
		entry.refs--
		if entry.refs == 0 {
			delete(k.locks, key)
		}
		k.mu.Unlock()
	}
}

// RulesStorage retrieves, validates, and caches Public Suffix Lists
// (PHP: Pdp\Storage\RulesStorage).
type RulesStorage struct {
	cache   Cache
	client  *RulesClient
	prefix  string
	ttl     time.Duration
	keyLock keyLocks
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
// to HTTP fetch on miss or corrupt/unauthenticated cached payload (PHP: RulesStorage::get).
// Concurrent misses for the same URI are coalesced.
func (s *RulesStorage) Get(ctx context.Context, uri string) (*Rules, error) {
	key := storageCacheKey(s.prefix, uri)
	if parsed, ok := s.tryCache(ctx, key); ok {
		return parsed, nil
	}

	unlock := s.keyLock.lock(key)
	defer unlock()

	// Re-check cache after acquiring per-key lock so coalesced callers reuse a fresh fill.
	if parsed, ok := s.tryCache(ctx, key); ok {
		return parsed, nil
	}

	raw, err := s.client.fetchRaw(ctx, uri)
	if err != nil {
		return nil, err
	}
	parsed, err := s.client.parseRaw(raw)
	if err != nil {
		return nil, err
	}
	if s.cache != nil {
		sealed := sealCachePayload(s.client.cfg.cacheHMACKey, []byte(key), raw, time.Now())
		_ = s.cache.Set(ctx, key, sealed, s.ttl)
	}
	return parsed, nil
}

func (s *RulesStorage) tryCache(ctx context.Context, key string) (*Rules, bool) {
	if s.cache == nil {
		return nil, false
	}
	stored, ok, err := s.cache.Get(ctx, key)
	if err != nil || !ok {
		return nil, false
	}
	raw, authentic := openCachePayload(s.client.cfg.cacheHMACKey, []byte(key), stored, s.ttl, time.Now())
	if !authentic || int64(len(raw)) > s.client.cfg.maxBytes {
		return nil, false
	}
	parsed, parseErr := s.client.parseRaw(raw)
	if parseErr != nil {
		return nil, false
	}
	return parsed, true
}

// Refresh fetches a fresh Public Suffix List from uri, validates it before updating the cache,
// and returns the parsed Rules. Cache write errors are returned to the caller so operators and
// scheduled refresh commands detect failed publication.
func (s *RulesStorage) Refresh(ctx context.Context, uri string) (*Rules, error) {
	key := storageCacheKey(s.prefix, uri)
	unlock := s.keyLock.lock(key)
	defer unlock()

	raw, err := s.client.fetchRaw(ctx, uri)
	if err != nil {
		return nil, err
	}
	parsed, err := s.client.parseRaw(raw)
	if err != nil {
		return nil, err
	}
	if s.cache != nil {
		sealed := sealCachePayload(s.client.cfg.cacheHMACKey, []byte(key), raw, time.Now())
		if setErr := s.cache.Set(ctx, key, sealed, s.ttl); setErr != nil {
			return parsed, fmt.Errorf("domainparser: failed to store refreshed public suffix list in cache: %w", setErr)
		}
	}
	return parsed, nil
}

// Delete removes the cached Public Suffix List entry for uri (PHP: RulesStorage::delete).
func (s *RulesStorage) Delete(ctx context.Context, uri string) error {
	if s.cache == nil {
		return nil
	}
	key := storageCacheKey(s.prefix, uri)
	unlock := s.keyLock.lock(key)
	defer unlock()
	return s.cache.Delete(ctx, key)
}

// TopLevelDomainsStorage retrieves, validates, and caches IANA Root Zone TLD lists
// (PHP: Pdp\Storage\TopLevelDomainsStorage).
type TopLevelDomainsStorage struct {
	cache   Cache
	client  *TopLevelDomainsClient
	prefix  string
	ttl     time.Duration
	keyLock keyLocks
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
// to HTTP fetch on miss or corrupt/unauthenticated cached payload
// (PHP: TopLevelDomainsStorage::get). Concurrent misses for the same URI are coalesced.
func (s *TopLevelDomainsStorage) Get(ctx context.Context, uri string) (*TopLevelDomains, error) {
	key := storageCacheKey(s.prefix, uri)
	if parsed, ok := s.tryCache(ctx, key); ok {
		return parsed, nil
	}

	unlock := s.keyLock.lock(key)
	defer unlock()

	if parsed, ok := s.tryCache(ctx, key); ok {
		return parsed, nil
	}

	raw, err := s.client.fetchRaw(ctx, uri)
	if err != nil {
		return nil, err
	}
	parsed, err := parseTopLevelDomainsBytes(raw)
	if err != nil {
		return nil, err
	}
	if s.cache != nil {
		sealed := sealCachePayload(s.client.cfg.cacheHMACKey, []byte(key), raw, time.Now())
		_ = s.cache.Set(ctx, key, sealed, s.ttl)
	}
	return parsed, nil
}

func (s *TopLevelDomainsStorage) tryCache(ctx context.Context, key string) (*TopLevelDomains, bool) {
	if s.cache == nil {
		return nil, false
	}
	stored, ok, err := s.cache.Get(ctx, key)
	if err != nil || !ok {
		return nil, false
	}
	raw, authentic := openCachePayload(s.client.cfg.cacheHMACKey, []byte(key), stored, s.ttl, time.Now())
	if !authentic || int64(len(raw)) > s.client.cfg.maxBytes {
		return nil, false
	}
	parsed, parseErr := parseTopLevelDomainsBytes(raw)
	if parseErr != nil {
		return nil, false
	}
	return parsed, true
}

// Refresh fetches a fresh IANA TLD list from uri, validates it before updating the cache,
// and returns the parsed TopLevelDomains. Cache write errors are returned to the caller.
func (s *TopLevelDomainsStorage) Refresh(ctx context.Context, uri string) (*TopLevelDomains, error) {
	key := storageCacheKey(s.prefix, uri)
	unlock := s.keyLock.lock(key)
	defer unlock()

	raw, err := s.client.fetchRaw(ctx, uri)
	if err != nil {
		return nil, err
	}
	parsed, err := parseTopLevelDomainsBytes(raw)
	if err != nil {
		return nil, err
	}
	if s.cache != nil {
		sealed := sealCachePayload(s.client.cfg.cacheHMACKey, []byte(key), raw, time.Now())
		if setErr := s.cache.Set(ctx, key, sealed, s.ttl); setErr != nil {
			return parsed, fmt.Errorf("domainparser: failed to store refreshed TLD list in cache: %w", setErr)
		}
	}
	return parsed, nil
}

// Delete removes the cached IANA TLD list entry for uri (PHP: TopLevelDomainsStorage::delete).
func (s *TopLevelDomainsStorage) Delete(ctx context.Context, uri string) error {
	if s.cache == nil {
		return nil
	}
	key := storageCacheKey(s.prefix, uri)
	unlock := s.keyLock.lock(key)
	defer unlock()
	return s.cache.Delete(ctx, key)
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
