package laraveldomainparser

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/cache"
	"go.laravel.com/config"
	"go.laravel.com/console"
	"go.laravel.com/db"

	domainparser "github.com/bowerbird-si/laravel-go-domain-parser"
)

// Package installs the domain parser service and the domain-parser:refresh console command
// into a Laravel for Go application.
type Package struct {
	configure []func(cfg *Config)
}

// New returns a [*Package] whose configure callbacks run after reading DOMAIN_PARSER_* env vars.
func New(configure ...func(cfg *Config)) *Package {
	return &Package{configure: slices.Clone(configure)}
}

// Register validates configuration, installs [*Service], and registers the domain-parser:refresh
// console command. Invalid configuration returns an error so the application fails fast at boot.
func (p *Package) Register(app *laravel.Registrar) error {
	if p == nil {
		return errors.New("laraveldomainparser: package is nil; construct it with New")
	}

	cfg := DefaultConfig(app.Env(), app.Config().App)
	if err := app.Env().Err(); err != nil {
		return fmt.Errorf("laraveldomainparser: %w", err)
	}
	for _, change := range p.configure {
		if change != nil {
			change(&cfg)
		}
	}

	svc, err := NewService(cfg)
	if err != nil {
		return fmt.Errorf("laraveldomainparser: %w", err)
	}

	app.Services(svc)
	app.Commands(&refreshCommand{service: svc})
	return nil
}

// From returns the application's registered [*Service]. It panics when ctx carries no
// application with [Package] registered.
func From(ctx context.Context) *Service {
	return laravel.ServicesOf[*Service](ctx)
}

// ConfigFrom returns a copy of the application's validated [Config].
func ConfigFrom(ctx context.Context) Config {
	return From(ctx).Config()
}

type refreshCommand struct {
	service *Service
}

func (*refreshCommand) Name() string { return "domain-parser:refresh" }

func (*refreshCommand) Description() string {
	return "Refresh cached Mozilla Public Suffix List and IANA Root Zone TLD snapshots"
}

func (c *refreshCommand) Run(ctx context.Context, out *console.Console) error {
	out.Line("Refreshing Public Suffix List and IANA TLD list...")
	if err := c.service.Refresh(ctx); err != nil {
		out.Error(err.Error())
		return console.Exit(1)
	}
	out.Success("Domain parser lists refreshed successfully.")
	return nil
}

const cacheTimeout = 2 * time.Second

type laravelCacheBridge struct {
	store    string
	maxBytes int64
}

func cacheContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(db.ReadFromWriter(db.TrackWrites(db.Outside(ctx))), cacheTimeout)
}

func resolveCacheStore(ctx context.Context, name string) (c *cache.Cache, prefix string, err error) {
	defer func() {
		if r := recover(); r != nil {
			c, prefix, err = nil, "", fmt.Errorf("laraveldomainparser: cannot resolve cache store %q", cmp.Or(name, "default"))
		}
	}()
	if name != "" && name != "default" {
		c = cache.Use(name).Resolve(ctx)
	} else {
		c = cache.From(ctx)
	}
	prefix = config.From(ctx).Cache.Prefix
	if _, failover := c.Store().(*cache.FailoverStore); failover {
		return nil, "", fmt.Errorf("laraveldomainparser: failover cache store %q cannot hold domain lists", cmp.Or(name, "default"))
	}
	return c, prefix, nil
}

func (b *laravelCacheBridge) Get(ctx context.Context, key string) ([]byte, bool, error) {
	ctx, cancel := cacheContext(ctx)
	defer cancel()
	c, prefix, err := resolveCacheStore(ctx, b.store)
	if err != nil {
		return nil, false, err
	}
	raw, err := c.Store().Get(ctx, prefix+key)
	if err != nil || raw == nil {
		return nil, false, err
	}
	if int64(len(raw)) > b.maxBytes+128 {
		return nil, true, domainparser.ErrListTooLarge
	}
	return raw, true, nil
}

func (b *laravelCacheBridge) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	ctx, cancel := cacheContext(ctx)
	defer cancel()
	c, prefix, err := resolveCacheStore(ctx, b.store)
	if err != nil {
		return err
	}
	return c.Store().Put(ctx, prefix+key, value, ttl)
}

func (b *laravelCacheBridge) Delete(ctx context.Context, key string) error {
	ctx, cancel := cacheContext(ctx)
	defer cancel()
	c, prefix, err := resolveCacheStore(ctx, b.store)
	if err != nil {
		return err
	}
	return c.Store().Forget(ctx, prefix+key)
}
