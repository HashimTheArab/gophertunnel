package auth

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

// XAS and SISU requests must name the XAL build the game ships, or they look like an outdated client.
func TestConfigsUseShippedXALBuild(t *testing.T) {
	for name, tc := range map[string]struct{ got, want string }{
		"Android": {AndroidConfig.UserAgent, "XAL Android 2025.11.20251111.000"},
		"iOS":     {IOSConfig.UserAgent, "XAL iOS 2025.11.20251111.000"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s UserAgent = %q, want %q", name, tc.got, tc.want)
		}
	}
}

// RefreshTokenSourceContext must use the context HTTP client and never fall back to stdout on nil tokens.
func TestRefreshTokenSourceContextUsesContextClientAndRejectsNil(t *testing.T) {
	if _, err := AndroidConfig.RefreshTokenSourceContext(context.Background(), nil).Token(); err == nil {
		t.Fatal("nil token succeeded, want error")
	}
	var calls int
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"access_token":"fresh","token_type":"bearer","refresh_token":"r2","expires_in":3600}`)),
			Request:    req,
		}, nil
	})}
	ctx := WithContextClient(context.Background(), client)
	src := AndroidConfig.RefreshTokenSourceContext(ctx, &oauth2.Token{
		AccessToken:  "stale",
		RefreshToken: "r1",
		TokenType:    "bearer",
		Expiry:       time.Now().Add(-time.Hour),
	})
	tok, err := src.Token()
	if err != nil {
		t.Fatalf("Token(): %v", err)
	}
	if tok.AccessToken != "fresh" || calls != 1 {
		t.Fatalf("tok=%q calls=%d", tok.AccessToken, calls)
	}
}

// Typed-nil XBLTokenCache in context must not panic in ContextSession.
func TestContextSessionHandlesTypedNilCache(t *testing.T) {
	var nilCache *XBLTokenCache
	ctx := WithXBLTokenCache(context.Background(), nilCache)
	if sess := ContextSession(ctx, oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "a"})); sess == nil {
		t.Fatal("ContextSession returned nil")
	}
}

// A session seeded by ContextSession must not serve RequestXBLToken calls made for another account.
func TestRequestXBLTokenReplacesContextSessionForDifferentToken(t *testing.T) {
	for name, consumed := range map[string]bool{"unused session": false, "used session": true} {
		t.Run(name, func(t *testing.T) {
			ctx, cache, sisuBodies := newFakeXboxContext(t)
			first := ContextSession(ctx, oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "account-a", RefreshToken: "ra"}))
			if consumed {
				_, _ = first.UserToken(ctx)
				if got := sisuBodies(); !strings.Contains(got, "account-a") {
					t.Fatalf("SISU requests = %q, want account-a", got)
				}
			}
			before := len(sisuBodies())
			_, _ = RequestXBLToken(ctx, &oauth2.Token{AccessToken: "account-b", RefreshToken: "rb"}, "http://xboxlive.com")
			got := sisuBodies()[before:]
			if !strings.Contains(got, "account-b") || strings.Contains(got, "account-a") {
				t.Fatalf("SISU requests = %q, want only account-b", got)
			}
			if cache.Session() == first {
				t.Fatal("cache kept the other account's session")
			}
		})
	}
}

// Sessions already bound to the token, or supplied through ReuseTokenCache, must be kept.
func TestRequestXBLTokenKeepsMatchingSession(t *testing.T) {
	tok := &oauth2.Token{AccessToken: "account-a", RefreshToken: "ra"}
	ctx, cache, _ := newFakeXboxContext(t)
	first := ContextSession(ctx, oauth2.StaticTokenSource(tok))
	_, _ = first.UserToken(ctx)
	_, _ = RequestXBLToken(ctx, tok, "http://xboxlive.com")
	if cache.Session() != first {
		t.Fatal("same token replaced the context session")
	}

	reused := ReuseTokenCache(first)
	_, _ = RequestXBLToken(WithXBLTokenCache(ctx, reused), &oauth2.Token{AccessToken: "other"}, "http://xboxlive.com")
	if reused.Session() != first {
		t.Fatal("RequestXBLToken replaced the caller-supplied session")
	}
}

// newFakeXboxContext returns a cached auth context whose SISU requests are recorded and rejected.
func newFakeXboxContext(t *testing.T) (context.Context, *XBLTokenCache, func() string) {
	t.Helper()
	var (
		mu     sync.Mutex
		bodies strings.Builder
	)
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		resp := &http.Response{StatusCode: http.StatusUnauthorized, Header: make(http.Header), Body: http.NoBody, Request: req}
		switch req.URL.Host {
		case "device.auth.xboxlive.com":
			now := time.Now().UTC()
			resp.StatusCode = http.StatusOK
			resp.Body = io.NopCloser(strings.NewReader(`{"IssueInstant":"` + now.Format(time.RFC3339) +
				`","NotAfter":"` + now.Add(time.Hour).Format(time.RFC3339) +
				`","Token":"device","DisplayClaims":{"xdi":{"did":"1","dcs":"0"}}}`))
		case "title.mgt.xboxlive.com":
			resp.StatusCode = http.StatusOK
			resp.Body = io.NopCloser(strings.NewReader(`{"EndPoints":[{"Protocol":"https","Host":"*.xboxlive.com",` +
				`"HostType":"wildcard","RelyingParty":"http://xboxlive.com","TokenType":"JWT","SignaturePolicyIndex":0}],` +
				`"SignaturePolicies":[{"Version":1,"SupportedAlgorithms":["ES256"],"MaxBodyBytes":8192}]}`))
		case "sisu.xboxlive.com":
			b, err := io.ReadAll(req.Body)
			if err != nil {
				return nil, err
			}
			mu.Lock()
			bodies.Write(b)
			mu.Unlock()
		}
		return resp, nil
	})}
	cache := AndroidConfig.NewTokenCache()
	ctx := WithXBLTokenCache(WithContextClient(t.Context(), client), cache)
	return ctx, cache, func() string {
		mu.Lock()
		defer mu.Unlock()
		return bodies.String()
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
