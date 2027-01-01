package auth

import (
	"context"
	"io"
	"net/http"
	"strings"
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

// Typed-nil XBLTokenCache in context must not panic in ContextSession or RequestXBLToken.
func TestTypedNilXBLTokenCacheDoesNotPanic(t *testing.T) {
	var nilCache *XBLTokenCache
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusUnauthorized, Header: make(http.Header), Body: http.NoBody, Request: req}, nil
	})}
	ctx := WithXBLTokenCache(WithContextClient(context.Background(), client), nilCache)
	if sess := ContextSession(ctx, oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "a"})); sess == nil {
		t.Fatal("ContextSession returned nil")
	}
	if _, err := RequestXBLToken(ctx, &oauth2.Token{AccessToken: "a", Expiry: time.Now().Add(time.Hour)}, "http://xboxlive.com"); err == nil {
		t.Fatal("expected HTTP 401 error, got nil")
	}
}

// Same-account refresh-token rotation must keep the cached SISU session instead of evicting it.
func TestRequestXBLTokenKeepsSessionAcrossRefreshRotation(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusUnauthorized, Header: make(http.Header), Body: http.NoBody, Request: req}, nil
	})}
	cache := AndroidConfig.NewTokenCache()
	ctx := WithXBLTokenCache(WithContextClient(t.Context(), client), cache)

	first := ContextSession(ctx, oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "a1", RefreshToken: "r1"}))
	_, _ = RequestXBLToken(ctx, &oauth2.Token{AccessToken: "a2", RefreshToken: "r2", Expiry: time.Now().Add(time.Hour)}, "http://xboxlive.com")
	if cache.Session() != first {
		t.Fatal("refresh rotation evicted the cached SISU session")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := f(r)
	if resp != nil && resp.Body == nil {
		resp.Body = io.NopCloser(strings.NewReader(""))
	}
	return resp, err
}
