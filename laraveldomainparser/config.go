package laraveldomainparser

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"go.laravel.com/config"

	domainparser "github.com/bowerbird-si/laravel-go-domain-parser"
)

// Default configuration values for the Laravel for Go domain parser adapter.
const (
	DefaultCachePrefix = "domain_parser:"
	DefaultCacheTTL    = 24 * time.Hour
	DefaultMessage     = "The :attribute field must be a valid domain name."
)

// Config configures the Laravel for Go domain parser service, cache-backed refresher,
// and validation rule defaults.
type Config struct {
	// PublicSuffixListURI is the HTTPS URL fetched when refreshing the Mozilla Public Suffix List.
	// Set by DOMAIN_PARSER_PSL_URI (default: domainparser.PublicSuffixListURI).
	PublicSuffixListURI string
	// TopLevelDomainListURI is the HTTPS URL fetched when refreshing the IANA Root Zone TLD list.
	// Set by DOMAIN_PARSER_TLD_URI (default: domainparser.TopLevelDomainListURI).
	TopLevelDomainListURI string
	// PublicSuffixListPath optionally points to a local public_suffix_list.dat file.
	// When non-empty, Rules are loaded from disk instead of HTTP/cache.
	// Relative paths resolve against App.BasePath. Set by DOMAIN_PARSER_PSL_PATH.
	PublicSuffixListPath string
	// TopLevelDomainListPath optionally points to a local tlds-alpha-by-domain.txt file.
	// When non-empty, TopLevelDomains are loaded from disk instead of HTTP/cache.
	// Relative paths resolve against App.BasePath. Set by DOMAIN_PARSER_TLD_PATH.
	TopLevelDomainListPath string
	// UseBundledFallback falls back to the bundled PSL and IANA snapshots when cache and remote
	// fetch fail. Set by DOMAIN_PARSER_BUNDLED_FALLBACK (default: true).
	UseBundledFallback bool
	// CacheEnabled enables storing fetched list bytes in Laravel's cache store.
	// Set by DOMAIN_PARSER_CACHE_ENABLED (default: true).
	CacheEnabled bool
	// CacheStore names the Laravel cache store; "" or "default" uses the application default store.
	// Set by DOMAIN_PARSER_CACHE_STORE.
	CacheStore string
	// CachePrefix prefixes cache keys created by the package.
	// Set by DOMAIN_PARSER_CACHE_PREFIX (default: "domain_parser:").
	CachePrefix string
	// CacheTTL controls how long fetched lists remain cached.
	// Set by DOMAIN_PARSER_CACHE_TTL (default: 24h).
	CacheTTL time.Duration
	// RefreshInterval controls how often in-memory parsed lists check cache/source again.
	// 0 keeps the loaded snapshot in memory until Refresh or Forget is called.
	// Set by DOMAIN_PARSER_REFRESH_INTERVAL (default: 0).
	RefreshInterval time.Duration
	// HTTPTimeout bounds each remote list fetch.
	// Set by DOMAIN_PARSER_HTTP_TIMEOUT (default: 15s).
	HTTPTimeout time.Duration
	// MaxListBytes caps the size of any read or fetched PSL or IANA list.
	// Set by DOMAIN_PARSER_MAX_LIST_BYTES (default: 10 MiB, max: 64 MiB).
	MaxListBytes int64
	// Message is the default validation failure message for ValidDomain rules.
	Message string

	// HTTPClient overrides the HTTP client used for remote list refreshes.
	HTTPClient domainparser.HTTPDoer
	// Cache overrides the cache backend (otherwise the Laravel cache store is bridged).
	Cache domainparser.Cache
	// AllowHTTP permits plain http:// list URIs (programmatic only; intended for tests).
	AllowHTTP bool
}

// DefaultConfig reads configuration from env with safe defaults.
func DefaultConfig(env *config.Env, app config.App) Config {
	cfg := Config{
		PublicSuffixListURI:   domainparser.PublicSuffixListURI,
		TopLevelDomainListURI: domainparser.TopLevelDomainListURI,
		UseBundledFallback:    true,
		CacheEnabled:          true,
		CachePrefix:           DefaultCachePrefix,
		CacheTTL:              DefaultCacheTTL,
		RefreshInterval:       0,
		HTTPTimeout:           domainparser.DefaultHTTPTimeout,
		MaxListBytes:          domainparser.DefaultMaxListBytes,
		Message:               DefaultMessage,
	}
	if env == nil {
		return cfg
	}

	cfg.PublicSuffixListURI = env.String("DOMAIN_PARSER_PSL_URI", cfg.PublicSuffixListURI)
	cfg.TopLevelDomainListURI = env.String("DOMAIN_PARSER_TLD_URI", cfg.TopLevelDomainListURI)
	cfg.PublicSuffixListPath = env.String("DOMAIN_PARSER_PSL_PATH", "")
	cfg.TopLevelDomainListPath = env.String("DOMAIN_PARSER_TLD_PATH", "")
	cfg.UseBundledFallback = env.Bool("DOMAIN_PARSER_BUNDLED_FALLBACK", cfg.UseBundledFallback)
	cfg.CacheEnabled = env.Bool("DOMAIN_PARSER_CACHE_ENABLED", cfg.CacheEnabled)
	cfg.CacheStore = env.String("DOMAIN_PARSER_CACHE_STORE", "")
	cfg.CachePrefix = env.String("DOMAIN_PARSER_CACHE_PREFIX", cfg.CachePrefix)
	cfg.CacheTTL = readDuration(env, "DOMAIN_PARSER_CACHE_TTL", cfg.CacheTTL, false)
	cfg.RefreshInterval = readDuration(env, "DOMAIN_PARSER_REFRESH_INTERVAL", cfg.RefreshInterval, true)
	cfg.HTTPTimeout = readDuration(env, "DOMAIN_PARSER_HTTP_TIMEOUT", cfg.HTTPTimeout, false)
	cfg.MaxListBytes = readInt64(env, "DOMAIN_PARSER_MAX_LIST_BYTES", cfg.MaxListBytes)

	if cfg.PublicSuffixListPath != "" && !filepath.IsAbs(cfg.PublicSuffixListPath) && app.BasePath != "" {
		cfg.PublicSuffixListPath = filepath.Join(app.BasePath, cfg.PublicSuffixListPath)
	}
	if cfg.TopLevelDomainListPath != "" && !filepath.IsAbs(cfg.TopLevelDomainListPath) && app.BasePath != "" {
		cfg.TopLevelDomainListPath = filepath.Join(app.BasePath, cfg.TopLevelDomainListPath)
	}
	return cfg
}

func readDuration(env *config.Env, key string, fallback time.Duration, allowZero bool) time.Duration {
	return env.Value(key, fallback, func(raw string) (time.Duration, error) {
		d, err := time.ParseDuration(raw)
		if err != nil || d < 0 || (!allowZero && d == 0) {
			return 0, errors.New("must be a valid positive duration such as 24h")
		}
		return d, nil
	})
}

func readInt64(env *config.Env, key string, fallback int64) int64 {
	return env.Value(key, fallback, func(raw string) (int64, error) {
		var n int64
		if _, err := fmt.Sscanf(strings.TrimSpace(raw), "%d", &n); err != nil || n <= 0 {
			return 0, errors.New("must be a positive integer byte limit")
		}
		return n, nil
	})
}

// Validate checks cfg for invalid URIs, bounds, or durations.
func (c Config) Validate() error {
	if c.PublicSuffixListPath == "" {
		if err := validateListURI("PublicSuffixListURI", c.PublicSuffixListURI, c.AllowHTTP); err != nil {
			return err
		}
	}
	if c.TopLevelDomainListPath == "" {
		if err := validateListURI("TopLevelDomainListURI", c.TopLevelDomainListURI, c.AllowHTTP); err != nil {
			return err
		}
	}
	if c.CacheTTL <= 0 {
		return errors.New("CacheTTL must be greater than zero")
	}
	if c.RefreshInterval < 0 {
		return errors.New("RefreshInterval cannot be negative")
	}
	if c.HTTPTimeout <= 0 {
		return errors.New("HTTPTimeout must be greater than zero")
	}
	if c.MaxListBytes <= 0 || c.MaxListBytes > domainparser.MaxAllowedListBytes {
		return fmt.Errorf("MaxListBytes must be between 1 and %d", domainparser.MaxAllowedListBytes)
	}
	return nil
}

func validateListURI(field, raw string, allowHTTP bool) error {
	if raw == "" {
		return fmt.Errorf("%s cannot be empty when no local file path is set", field)
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("%s is not a valid URL: %q", field, raw)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && !(allowHTTP && scheme == "http") {
		return fmt.Errorf("%s must use https scheme: %q", field, raw)
	}
	return nil
}
