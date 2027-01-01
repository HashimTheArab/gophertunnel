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

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
