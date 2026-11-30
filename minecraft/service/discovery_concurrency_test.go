package service

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sandertv/gophertunnel/minecraft/auth"
)

// discoveryTransport controls discovery replies without a real network connection.
type discoveryTransport func(*http.Request) (*http.Response, error)

// RoundTrip runs the supplied discovery handler.
func (f discoveryTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// isolateDiscoveryCache empties the process-wide discovery cache for the test and again after it.
func isolateDiscoveryCache(t *testing.T) {
	clear := func() {
		discoveryCacheMu.Lock()
		discoveryCache = make(map[string]discoveryEntry)
		discoveryRefreshing = make(map[string]bool)
		discoveryCacheMu.Unlock()
	}
	clear()
	t.Cleanup(clear)
}

// discoveryOK is a successful, empty discovery reply.
func discoveryOK() *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"result":{"serviceEnvironments":{"auth":{"prod":{}}}}}`))}
}

// Slow discovery must leave cached entries readable and let queued callers cancel.
func TestDiscoveryStallDoesNotBlockCacheOrCancellation(t *testing.T) {
	isolateDiscoveryCache(t)
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		started := make(chan struct{})
		ctx := auth.WithContextClient(context.Background(), &http.Client{Transport: discoveryTransport(func(r *http.Request) (*http.Response, error) {
			if strings.HasSuffix(r.URL.Path, "/slow") {
				close(started)
				<-release
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"result":{"serviceEnvironments":{"auth":{"prod":{}}}}}`))}, nil
		})})
		if _, err := Discover(ctx, t.Name(), "cached"); err != nil {
			t.Fatal(err)
		}
		owner := make(chan struct{})
		go func() { _, _ = Discover(ctx, t.Name(), "slow"); close(owner) }()
		<-started
		cached := make(chan error, 1)
		go func() { _, err := Discover(ctx, t.Name(), "cached"); cached <- err }()
		wait, cancel := context.WithCancel(ctx)
		canceled := make(chan error, 1)
		go func() { _, err := Discover(wait, t.Name(), "slow"); canceled <- err }()
		synctest.Wait()
		cancel()
		synctest.Wait()
		cacheReady, cancelReady := len(cached) == 1, len(canceled) == 1
		close(release)
		<-owner
		if err := <-cached; err != nil {
			t.Fatal(err)
		}
		if err := <-canceled; !errors.Is(err, context.Canceled) {
			t.Errorf("queued request error = %v", err)
		}
		if !cacheReady || !cancelReady {
			t.Fatalf("before release: cached ready = %v, canceled ready = %v", cacheReady, cancelReady)
		}
	})
}

// A caller that cancels must not cancel the shared request for other callers waiting on it.
func TestDiscoveryOwnerCancellationDoesNotFailWaiters(t *testing.T) {
	isolateDiscoveryCache(t)
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		started := make(chan struct{})
		base := auth.WithContextClient(context.Background(), &http.Client{Transport: discoveryTransport(func(r *http.Request) (*http.Response, error) {
			close(started)
			select {
			case <-release:
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"result":{"serviceEnvironments":{"auth":{"prod":{}}}}}`))}, nil
		})})
		ownerCtx, cancelOwner := context.WithCancel(base)
		owner := make(chan error, 1)
		go func() { _, err := Discover(ownerCtx, t.Name(), "shared"); owner <- err }()
		<-started
		waiter := make(chan error, 1)
		go func() { _, err := Discover(base, t.Name(), "shared"); waiter <- err }()
		synctest.Wait()
		cancelOwner()
		if err := <-owner; !errors.Is(err, context.Canceled) {
			t.Fatalf("owner error = %v, want context.Canceled", err)
		}
		close(release)
		if err := <-waiter; err != nil {
			t.Fatalf("waiter error after the owner canceled = %v", err)
		}
	})
}

// Callers using different HTTP clients must not share one request, so one client's failure is not another's;
// a failed request falls back to what another client cached meanwhile.
func TestDiscoveryDoesNotShareRequestsAcrossClients(t *testing.T) {
	isolateDiscoveryCache(t)
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		started := make(chan struct{})
		var once sync.Once
		failing := auth.WithContextClient(context.Background(), &http.Client{Transport: discoveryTransport(func(*http.Request) (*http.Response, error) {
			once.Do(func() { close(started) })
			<-release
			return nil, errors.New("proxy unavailable")
		})})
		working := auth.WithContextClient(context.Background(), &http.Client{Transport: discoveryTransport(func(*http.Request) (*http.Response, error) {
			return discoveryOK(), nil
		})})
		failed := make(chan error, 1)
		go func() { _, err := Discover(failing, t.Name(), "shared"); failed <- err }()
		<-started
		if _, err := Discover(working, t.Name(), "shared"); err != nil {
			t.Fatalf("working client got %v", err)
		}
		close(release)
		if err := <-failed; err != nil {
			t.Fatalf("failing client got %v, want the result the working client cached", err)
		}
	})
}

// An answer to a request that started before another request answered does not replace that newer answer.
func TestDiscoveryKeepsTheLaterRequestsAnswer(t *testing.T) {
	isolateDiscoveryCache(t)
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		older := auth.WithContextClient(context.Background(), &http.Client{Transport: discoveryTransport(func(*http.Request) (*http.Response, error) {
			<-release
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"result":{"serviceEnvironments":{"old":{"prod":{}}}}}`))}, nil
		})})
		newer := auth.WithContextClient(context.Background(), &http.Client{Transport: discoveryTransport(func(*http.Request) (*http.Response, error) {
			return discoveryOK(), nil
		})})
		done := make(chan *Discovery, 1)
		go func() { d, _ := Discover(older, t.Name(), "test"); done <- d }()
		synctest.Wait()
		time.Sleep(time.Second)
		if _, err := Discover(newer, t.Name(), "test"); err != nil {
			t.Fatal(err)
		}
		close(release)
		if d := <-done; d == nil || d.ServiceEnvironments["auth"] == nil {
			t.Fatalf("older request returned %+v, want the later request's answer", d)
		}
		if d, _ := Discover(newer, t.Name(), "test"); d.ServiceEnvironments["auth"] == nil {
			t.Fatalf("cached %+v, want the later request's answer", d)
		}
	})
}

// Concurrent callers for the same URL share one request, and later callers use its cached result.
func TestDiscoveryMakesOneRequestForConcurrentCallers(t *testing.T) {
	isolateDiscoveryCache(t)
	synctest.Test(t, func(t *testing.T) {
		calls, release := 0, make(chan struct{})
		ctx := auth.WithContextClient(context.Background(), &http.Client{Transport: discoveryTransport(func(*http.Request) (*http.Response, error) {
			calls++
			<-release
			return discoveryOK(), nil
		})})
		errs := make(chan error, 3)
		for range 3 {
			go func() { _, err := Discover(ctx, t.Name(), "test"); errs <- err }()
		}
		synctest.Wait()
		close(release)
		for range 3 {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}
		if _, err := Discover(ctx, t.Name(), "test"); err != nil || calls != 1 {
			t.Fatalf("err = %v, network calls = %d, want 1", err, calls)
		}
	})
}

// Once every caller has stopped waiting, the shared request still finishes within its deadline and fills the cache.
func TestDiscoveryFinishesSharedRequestWithoutWaiters(t *testing.T) {
	isolateDiscoveryCache(t)
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		calls, bounded := 0, false
		base := auth.WithContextClient(context.Background(), &http.Client{Transport: discoveryTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			_, bounded = r.Context().Deadline()
			select {
			case <-release:
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
			return discoveryOK(), nil
		})})
		first, cancelFirst := context.WithCancel(base)
		second, cancelSecond := context.WithCancel(base)
		errs := make(chan error, 2)
		go func() { _, err := Discover(first, t.Name(), "test"); errs <- err }()
		go func() { _, err := Discover(second, t.Name(), "test"); errs <- err }()
		synctest.Wait()
		cancelFirst()
		cancelSecond()
		for range 2 {
			if err := <-errs; !errors.Is(err, context.Canceled) {
				t.Fatalf("caller error = %v", err)
			}
		}
		close(release)
		synctest.Wait()
		if _, err := Discover(base, t.Name(), "test"); err != nil || calls != 1 || !bounded {
			t.Fatalf("err = %v, network calls = %d, want 1; request bounded = %v", err, calls, bounded)
		}
	})
}

// After discoveryTTL a discovery is served while it refreshes in the background, and kept with a backoff when that fails.
func TestDiscoveryRefreshesAfterTTL(t *testing.T) {
	isolateDiscoveryCache(t)
	synctest.Test(t, func(t *testing.T) {
		var calls int
		failing := false
		ctx := auth.WithContextClient(context.Background(), &http.Client{Transport: discoveryTransport(func(*http.Request) (*http.Response, error) {
			calls++
			if failing {
				return &http.Response{StatusCode: http.StatusBadRequest, Body: io.NopCloser(strings.NewReader(""))}, nil
			}
			return discoveryOK(), nil
		})})
		discover := func() *Discovery {
			t.Helper()
			d, err := Discover(ctx, t.Name(), "1.0.0")
			if err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			return d
		}
		first := discover()
		if discover() != first || calls != 1 {
			t.Fatalf("within the TTL: %d requests, want 1 and the cached discovery", calls)
		}
		time.Sleep(discoveryTTL)
		if discover() != first || calls != 2 {
			t.Fatalf("after the TTL: %d requests, want the cached discovery while one refresh runs", calls)
		}
		refreshed := discover()
		if refreshed == first || calls != 2 {
			t.Fatalf("after the refresh: %d requests, refreshed = %v", calls, refreshed != first)
		}
		failing = true
		time.Sleep(discoveryTTL)
		if discover() != refreshed || calls != 3 {
			t.Fatalf("failed refresh: %d requests, want 3 and the cached discovery", calls)
		}
		if discover() != refreshed || calls != 3 {
			t.Fatalf("after a failed refresh: %d requests, want no retry before discoveryRetry", calls)
		}
		time.Sleep(discoveryRetry)
		if discover() != refreshed || calls != 4 {
			t.Fatalf("after discoveryRetry: %d requests, want a retry", calls)
		}
	})
}

// A refresh that fails after another stored a fresh result leaves that result fresh.
func TestFailedRefreshKeepsAFreshResult(t *testing.T) {
	isolateDiscoveryCache(t)
	synctest.Test(t, func(t *testing.T) {
		const requestURL = "https://discovery.test/fresh"
		stale, fresh := &Discovery{}, &Discovery{}
		discoveryCacheMu.Lock()
		discoveryCache[requestURL] = discoveryEntry{d: stale, checked: time.Now().Add(-discoveryTTL)}
		discoveryCacheMu.Unlock()
		release := make(chan struct{})
		client := &http.Client{Transport: discoveryTransport(func(*http.Request) (*http.Response, error) {
			<-release
			return &http.Response{StatusCode: http.StatusBadRequest, Body: io.NopCloser(strings.NewReader(""))}, nil
		})}
		done := make(chan struct{})
		go func() {
			_, _ = refreshDiscovery(context.Background(), client, requestURL)
			close(done)
		}()
		synctest.Wait()
		discoveryCacheMu.Lock()
		discoveryCache[requestURL] = discoveryEntry{d: fresh, checked: time.Now()}
		discoveryCacheMu.Unlock()
		close(release)
		<-done
		if d, isFresh := cachedDiscovery(requestURL); d != fresh || !isFresh {
			t.Fatalf("cached discovery fresh = %v, same = %v, want the fresh result kept", isFresh, d == fresh)
		}
	})
}

// A background refresh releases its claim on the URL when it ends, so a later stale result is refreshed again.
func TestBackgroundRefreshReleasesItsClaim(t *testing.T) {
	isolateDiscoveryCache(t)
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		ctx := auth.WithContextClient(context.Background(), &http.Client{Transport: discoveryTransport(func(*http.Request) (*http.Response, error) {
			calls++
			return discoveryOK(), nil
		})})
		for range 3 {
			if _, err := Discover(ctx, t.Name(), "test"); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			time.Sleep(discoveryTTL)
		}
		if calls != 3 {
			t.Fatalf("discovery requests = %d, want 3", calls)
		}
	})
}

// A first discovery that lists no services is returned but fetched again after discoveryRetry.
func TestEmptyFirstDiscoveryIsFetchedAgainSoon(t *testing.T) {
	isolateDiscoveryCache(t)
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		ctx := auth.WithContextClient(context.Background(), &http.Client{Transport: discoveryTransport(func(*http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"result":{"serviceEnvironments":{}}}`))}, nil
		})})
		if _, err := Discover(ctx, t.Name(), "1.0.0"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(discoveryRetry)
		_, _ = Discover(ctx, t.Name(), "1.0.0")
		synctest.Wait()
		if calls != 2 {
			t.Fatalf("requests = %d, want the empty answer fetched again after discoveryRetry", calls)
		}
	})
}

// A refresh that omits a service keeps the cached entry for it.
func TestPartialRefreshKeepsOmittedServices(t *testing.T) {
	isolateDiscoveryCache(t)
	synctest.Test(t, func(t *testing.T) {
		reply := `{"result":{"serviceEnvironments":{"auth":{"prod":{"serviceUri":"https://old.test","issuer":"https://old.test"}},"store":{"prod":{}}}}}`
		ctx := auth.WithContextClient(context.Background(), &http.Client{Transport: discoveryTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(reply))}, nil
		})})
		if _, err := Discover(ctx, t.Name(), "1.0.0"); err != nil {
			t.Fatal(err)
		}
		reply = `{"result":{"serviceEnvironments":{"store":{"prod":{"moved":true}}}}}`
		time.Sleep(discoveryTTL)
		first, _ := Discover(ctx, t.Name(), "1.0.0")
		synctest.Wait()
		d, err := Discover(ctx, t.Name(), "1.0.0")
		if err != nil || d == first {
			t.Fatalf("refresh not stored: err = %v", err)
		}
		if got := string(d.ServiceEnvironments["store"]["prod"]); got != `{"moved":true}` {
			t.Fatalf("store = %s, want the refreshed entry", got)
		}
		var env AuthorizationEnvironment
		if err := d.Environment(&env); err != nil || env.ServiceURI == nil || env.ServiceURI.Host != "old.test" {
			t.Fatalf("auth after a partial refresh: %v, %v; want the cached entry", env.ServiceURI, err)
		}
	})
}
