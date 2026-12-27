package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// A preloaded verifier needs no configuration or key fetch at verification time.
func TestPreloadVerifierFetchesConfigurationAndKeysOnce(t *testing.T) {
	encoded := testJWK(t)
	var configurations, keys atomic.Int32
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			configurations.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": server.URL, "jwks_uri": server.URL + "/keys", "id_token_signing_alg_values_supported": []string{"ES256"}})
		case "/keys":
			keys.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{encoded}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	issuer, _ := url.Parse(server.URL)
	env := &AuthorizationEnvironment{Issuer: issuer, HTTPClient: server.Client()}
	for range 2 {
		if err := env.PreloadVerifier(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if cached, _ := env.keySet.keysFromCache(); len(cached) != 1 || configurations.Load() != 1 || keys.Load() != 1 {
		t.Fatalf("keys=%d configuration fetches=%d key fetches=%d, want 1 each", len(cached), configurations.Load(), keys.Load())
	}
}

// A refresh must publish its keys to the cache before its waiters return.
func TestKeysFromRemotePublishesCacheBeforeReturning(t *testing.T) {
	encoded := testJWK(t)
	requested, release := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(requested)
		<-release
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{encoded}})
	}))
	defer server.Close()
	set := newRefreshingKeySet(t.Context(), &AuthorizationEnvironment{HTTPClient: server.Client()}, server.URL, time.Hour, []string{"ES256"})
	done := make(chan error, 1)
	go func() {
		_, err := set.keysFromRemote(t.Context(), false)
		done <- err
	}()
	<-requested
	// Publication needs the write lock, so holding the read lock keeps a correct refresh from completing.
	set.mu.RLock()
	close(release)
	select {
	case <-done:
		set.mu.RUnlock()
		t.Fatal("keysFromRemote returned before publishing the fetched keys")
	case <-time.After(100 * time.Millisecond):
	}
	set.mu.RUnlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if cached, _ := set.keysFromCache(); len(cached) != 1 {
		t.Fatalf("cached keys = %d after refresh, want 1", len(cached))
	}
}

// testJWK returns a public ES256 signing key in the JWKS form the authorization service serves.
func testJWK(t *testing.T) map[string]any {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return publicJWK(t, key, "kid")
}

func publicJWK(t *testing.T, key *ecdsa.PrivateKey, id string) map[string]any {
	t.Helper()
	jwk, err := jose.JSONWebKey{Key: key.Public(), KeyID: id, Algorithm: "ES256", Use: "sig"}.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var encoded map[string]any
	if err := json.Unmarshal(jwk, &encoded); err != nil {
		t.Fatal(err)
	}
	encoded["x5t"] = strings.Repeat("ab", 20)
	return encoded
}

// A cancelled preload must not wait for another caller's OpenID request.
func TestCancelVerifierPreload(t *testing.T) {
	issuer, _ := url.Parse("https://issuer.invalid")
	start, release := make(chan struct{}), make(chan struct{})
	env := &AuthorizationEnvironment{Issuer: issuer, HTTPClient: &http.Client{Transport: discoveryTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/keys" {
			return &http.Response{StatusCode: http.StatusBadRequest, Body: http.NoBody, Request: r}, nil
		}
		close(start)
		<-release
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"jwks_uri":"https://issuer.invalid/keys"}`)), Request: r}, nil
	})}}
	first := make(chan error, 1)
	go func() { _, err := env.VerifierContext(t.Context()); first <- err }()
	<-start
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	second := make(chan error, 1)
	go func() { second <- env.PreloadVerifier(ctx) }()

	select {
	case err := <-second:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("cancelled preload: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("preload still waiting for configuration")
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
}

// A key rotation between preload and first login must still allow an on-demand refresh.
func TestVerifierRotationAfterPreload(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	old := testJWK(t)
	sign := func(id string) string {
		t.Helper()
		options := new(jose.SignerOptions)
		if id != "" {
			options.WithHeader("kid", id)
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, options)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := signer.Sign([]byte("payload"))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := signed.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	unknown := sign("unknown")
	for _, tc := range []struct {
		name, id                      string
		during, moved, retired, empty bool
	}{
		{name: "during", id: "next", during: true},
		{name: "after", id: "next"},
		{name: "no key ID"},
		{name: "reused key ID", id: "kid"},
		{name: "retired key URL", id: "next", moved: true},
		{name: "retired before preload", id: "next", moved: true, retired: true},
		{name: "empty during preload", id: "next", moved: true, empty: true, during: true},
		{name: "retired during preload", id: "next", moved: true, retired: true, during: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current := sign(tc.id)
			next := publicJWK(t, key, tc.id)
			synctest.Test(t, func(t *testing.T) {
				issuer, _ := url.Parse("https://issuer.invalid")
				started, release := make(chan struct{}), make(chan struct{})
				var requests atomic.Int32
				client := &http.Client{Transport: discoveryTransport(func(r *http.Request) (*http.Response, error) {
					body := `{"jwks_uri":"https://issuer.invalid/keys","id_token_signing_alg_values_supported":["ES256"]}`
					if tc.moved && requests.Load() > 0 {
						body = strings.Replace(body, "/keys", "/new", 1)
						if r.URL.Path == "/keys" {
							return &http.Response{StatusCode: http.StatusGone, Body: http.NoBody, Request: r}, nil
						}
					}
					if r.URL.Path == "/keys" || r.URL.Path == "/new" {
						key := next
						if requests.Add(1) == 1 {
							close(started)
							<-release
							if tc.empty {
								return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"keys":[]}`)), Request: r}, nil
							}
							if tc.retired {
								return &http.Response{StatusCode: http.StatusGone, Body: http.NoBody, Request: r}, nil
							}
							key = old
						}
						data, err := json.Marshal(map[string]any{"keys": []any{key}})
						if err != nil {
							return nil, err
						}
						body = string(data)
					}
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
				})}
				env := &AuthorizationEnvironment{Issuer: issuer, HTTPClient: client}
				warmed := make(chan error, 1)
				go func() { warmed <- env.PreloadVerifier(t.Context()) }()
				<-started
				if !tc.during {
					close(release)
					synctest.Wait()
				}
				verified := make(chan error, 1)
				go func() { _, err := env.keySet.VerifySignature(t.Context(), current); verified <- err }()
				if tc.during {
					synctest.Wait()
					close(release)
				}
				if err := <-verified; err != nil {
					t.Fatal(err)
				}
				if err := <-warmed; (err != nil) != (tc.retired || tc.empty) {
					t.Fatalf("unexpected preload result: %v", err)
				}
				if _, err := env.keySet.VerifySignature(t.Context(), unknown); err == nil {
					t.Fatal("accepted an unknown key ID")
				}
				if requests.Load() != 2 {
					t.Fatalf("key fetches = %d, want preload and one refresh", requests.Load())
				}
			})
		})
	}
}

// A stopped warm-up must release the next caller to retry configuration.
func TestVerifierRetryAfterCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		issuer, _ := url.Parse("https://issuer.invalid")
		var attempts atomic.Int32
		client := &http.Client{Transport: discoveryTransport(func(r *http.Request) (*http.Response, error) {
			if attempts.Add(1) == 1 {
				<-r.Context().Done()
				return nil, r.Context().Err()
			}
			return &http.Response{StatusCode: http.StatusOK, Request: r, Body: io.NopCloser(strings.NewReader(`{"jwks_uri":"https://issuer.invalid/keys"}`))}, nil
		})}
		env := &AuthorizationEnvironment{Issuer: issuer, HTTPClient: client}
		ctx, cancel := context.WithCancel(t.Context())
		stopped := make(chan error, 1)
		go func() { stopped <- env.PreloadVerifier(ctx) }()
		synctest.Wait()
		cancel()
		if err := <-stopped; !errors.Is(err, context.Canceled) {
			t.Fatalf("preload: %v", err)
		}
		retry, stop := context.WithTimeout(t.Context(), 15*time.Second)
		defer stop()
		if _, err := env.VerifierContext(retry); err != nil {
			t.Errorf("next caller could not retry: %v", err)
		}
	})
}
