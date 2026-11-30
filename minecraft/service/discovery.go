package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/sandertv/gophertunnel/minecraft/auth"
	"github.com/sandertv/gophertunnel/minecraft/auth/authclient"
	"github.com/sandertv/gophertunnel/minecraft/protocol"
	"github.com/sandertv/gophertunnel/minecraft/service/internal"
)

// Environment represents the configuration for a network service in Minecraft: Bedrock Edition.
// Each service must implement Environment as a struct representing a JSON object
// to be decoded from the nested value from [Discovery.ServiceEnvironments].
type Environment interface {
	// ServiceName returns the name of the service.
	// It is used as the top-most keys of [Discovery.ServiceEnvironments].
	ServiceName() string
}

// Discovery provides environments for various services for Minecraft: Bedrock Edition.
//
// A Discovery can be obtained from [Discover] using a specific application type with
// a build version.
type Discovery struct {
	// ServiceEnvironments is a map where each key represent a service name.
	// Each value contains a nested map where keys are environment types like
	// 'prod' and values are service-specific data represented as [json.RawMessage].
	//
	// Normally, 'prod' will be the only available type for the environment on
	// retail versions of the game.
	ServiceEnvironments map[string]map[string]json.RawMessage `json:"serviceEnvironments"`

	// SupportedEnvironments is a map where each key is the version of the game
	// and each value is a slice of supported environment types for the version.
	// Typically, the only environment type available for a version is "prod".
	SupportedEnvironments map[string][]string `json:"supportedEnvironments,omitempty"`

	// Fetched is when the request for the Discovery started, so a later one can be told from an earlier one.
	Fetched time.Time `json:"-"`
}

const (
	// ApplicationTypeDedicatedServer is the application type for Bedrock Dedicated Server.
	// distributed by Mojang/Microsoft. For only usage for listeners, it might be preferred
	// over ApplicationTypeMinecraftPE.
	ApplicationTypeDedicatedServer = "MinecraftDedicatedServer"

	// ApplicationTypeMinecraftPE is the application type for Minecraft: Bedrock Edition
	// clients on all platform.
	//
	// ApplicationTypeMinecraftPE should be the default application type used in most services
	// as indicates both server and client.
	ApplicationTypeMinecraftPE = "MinecraftPE"
)

var (
	// discoveryURL is the base URL used to make a GET request for obtaining a Discovery
	// from [Discover] with a specific application type and build version.
	discoveryURL = &url.URL{
		Scheme: "https",
		Host:   "client.discovery.minecraft-services.net",
	}

	// discoveryCache holds the result of [Discover] for each request URL, so services resolve their
	// environments without waiting on the network each time.
	discoveryCache   = make(map[string]discoveryEntry)
	discoveryCacheMu sync.Mutex
	// discoveryRequests shares one request between callers with nothing cached that discover the same URL with
	// the same client.
	discoveryRequests singleflight.Group
)

// discoveryTTL is how long a Discovery is reused before Discover fetches it again. Vanilla discovers once
// per launch; a long-running process refreshes so services Microsoft moves are picked up.
const discoveryTTL = time.Hour

// discoveryEntry is a cached Discovery and when it was last checked: fetched, or moved forward by a failed
// refresh so the next attempt waits for discoveryRetry.
type discoveryEntry struct {
	d       *Discovery
	checked time.Time
}

// Environment looks up for a value in [Discovery.ServiceEnvironments]
// using [Environment.ServiceName] as the key, then decodes the nested
// payload into the Environment.
//
// It is called by various network services on Minecraft: Bedrock Edition
// and is used to set up the environment based on remote configuration.
func (d *Discovery) Environment(env Environment) error {
	m, ok := d.ServiceEnvironments[env.ServiceName()]
	if !ok {
		return fmt.Errorf("minecraft/service: %q is not present in ServiceEnvironments", env.ServiceName())
	}
	m2, ok := m["prod"]
	if !ok {
		return fmt.Errorf("minecraft/service: %q is not present on %q in ServiceEnvironments", "prod", env.ServiceName())
	}
	return json.Unmarshal(m2, env)
}

// Default obtains a Discovery using [ApplicationTypeMinecraftPE] and
// [protocol.CurrentVersion] as the application type and version. It is
// a convenience wrapper around [Discover] for callers that do not need
// to specify these parameters explicitly.
func Default(ctx context.Context) (*Discovery, error) {
	return Discover(ctx, ApplicationTypeMinecraftPE, protocol.CurrentVersion)
}

// Discover obtains a Discover for the specific version for the specific
// application type. The returned Discovery contains environments for
// various services in Minecraft: Bedrock Edition and will be used as
// the configuration for each service.
//
// The version typically doesn't matter in any way, but it is still recommended
// to specify [protocol.CurrentVersion] to keep up the compatibility with the
// `protocol` package.
//
// Discover caches the result, so it can be called by various services without waiting for the network
// each time. After discoveryTTL the cached result is still returned while it is refreshed in the background.
func Discover(ctx context.Context, appType, version string) (*Discovery, error) {
	requestURL := discoveryURL.JoinPath("/api/v1.0/discovery", appType, "builds", version).String()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	client := auth.ContextClient(ctx)
	if d, fresh := cachedDiscovery(requestURL); d != nil {
		if !fresh && startRefresh(requestURL) {
			// The cached result is served while one request refreshes it in the background, bounded by its
			// call deadline.
			reqCtx := context.WithoutCancel(ctx)
			go func() {
				defer endRefresh(requestURL)
				_, _ = refreshDiscovery(reqCtx, client, requestURL)
			}()
		}
		return d, nil
	}
	// The request keeps client reachable, so no other client can reuse its address while the key is in use.
	key := fmt.Sprintf("%p %s", client, requestURL)
	refresh := func() (any, error) {
		// The shared request outlives callers that stop waiting, bounded by its call deadline.
		return refreshDiscovery(context.WithoutCancel(ctx), client, requestURL)
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-discoveryRequests.DoChan(key, refresh):
		if res.Err != nil {
			// A fetch with another client may have cached a result meanwhile.
			if d, _ := cachedDiscovery(requestURL); d != nil {
				return d, nil
			}
			return nil, res.Err
		}
		return res.Val.(*Discovery), nil
	}
}

// discoveryRetry is how long a cached Discovery is served again after a refresh failed, before the next
// refresh is tried.
const discoveryRetry = 5 * time.Minute

// refreshDiscovery fetches requestURL and caches the result. When the request fails, a cached result is
// kept and refreshed again after discoveryRetry.
func refreshDiscovery(ctx context.Context, client *http.Client, requestURL string) (*Discovery, error) {
	if d, fresh := cachedDiscovery(requestURL); fresh {
		return d, nil
	}
	start := time.Now()
	d, err := discover(ctx, client, requestURL)
	discoveryCacheMu.Lock()
	defer discoveryCacheMu.Unlock()
	cached, ok := discoveryCache[requestURL]
	if err == nil && ok && cached.d.Fetched.After(start) {
		// A request started later has answered already, so this answer may be older than it.
		return cached.d, nil
	}
	if err == nil && ok && len(d.ServiceEnvironments) == 0 {
		err = errors.New("minecraft/service: refreshed discovery lists no services")
	}
	if err == nil && ok {
		// A refresh keeps the cached entries it omits, so a partial answer cannot take a service away.
		for name, envs := range cached.d.ServiceEnvironments {
			merged := maps.Clone(envs)
			maps.Copy(merged, d.ServiceEnvironments[name])
			d.ServiceEnvironments[name] = merged
		}
	}
	if err == nil {
		d.Fetched = start
		checked := d.Fetched
		if len(d.ServiceEnvironments) == 0 {
			checked = checked.Add(discoveryRetry - discoveryTTL) // a first answer listing nothing is fetched again soon
		}
		discoveryCache[requestURL] = discoveryEntry{d: d, checked: checked}
		return d, nil
	}
	if e, ok := discoveryCache[requestURL]; ok && time.Since(e.checked) >= discoveryTTL {
		e.checked = time.Now().Add(discoveryRetry - discoveryTTL)
		discoveryCache[requestURL] = e
		slog.Warn("minecraft/service: refresh discovery failed, keeping the cached result",
			slog.String("url", requestURL), slog.Any("error", err))
	}
	return nil, err
}

// discoveryRefreshing holds the request URLs being refreshed in the background, guarded by discoveryCacheMu.
// The background refresh that claimed a URL releases it.
var discoveryRefreshing = make(map[string]bool)

// startRefresh reports whether a background refresh of requestURL should start, marking it started.
func startRefresh(requestURL string) bool {
	discoveryCacheMu.Lock()
	defer discoveryCacheMu.Unlock()
	if discoveryRefreshing[requestURL] {
		return false
	}
	discoveryRefreshing[requestURL] = true
	return true
}

// endRefresh releases a claim taken by startRefresh.
func endRefresh(requestURL string) {
	discoveryCacheMu.Lock()
	defer discoveryCacheMu.Unlock()
	delete(discoveryRefreshing, requestURL)
}

// cachedDiscovery returns the cached result of an earlier discovery of requestURL, if any, and whether it
// is younger than discoveryTTL.
func cachedDiscovery(requestURL string) (*Discovery, bool) {
	discoveryCacheMu.Lock()
	defer discoveryCacheMu.Unlock()
	e, ok := discoveryCache[requestURL]
	return e.d, ok && time.Since(e.checked) < discoveryTTL
}

// discover bounds one service lookup and retries transient HTTP failures.
func discover(ctx context.Context, client *http.Client, requestURL string) (*Discovery, error) {
	resp, err := authclient.Call(ctx, client, func(ctx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
		if err != nil {
			return nil, fmt.Errorf("make request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", internal.UserAgent)
		return req, nil
	}, authclient.CallOptions{Retry: authclient.RetryOptions{Attempts: 5}})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, NewResponseError(resp)
	}

	var result internal.Result[Discovery]
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode response body: %w", err)
	}
	return &result.Data, nil
}
