package minecraft

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/df-mc/go-nethernet"
	"github.com/df-mc/go-nethernet/endpoint"
	"github.com/pion/webrtc/v5"
	"github.com/sandertv/gophertunnel/minecraft/protocol"
)

func httpResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func loopbackNetherNetAPI() *webrtc.API {
	settings := nethernet.NewSettingEngine()
	settings.SetIncludeLoopbackCandidate(true)
	return webrtc.NewAPI(webrtc.WithSettingEngine(settings))
}

func TestProbeBatchesFollowVanillaOrder(t *testing.T) {
	gotDefault := probeBatches("play.example.com", 19132)
	wantDefault := [][]string{
		{"https://play.example.com:19132", "https://play.example.com"},
		{"http://play.example.com:19132", "http://play.example.com"},
	}
	if !slices.EqualFunc(gotDefault, wantDefault, slices.Equal) {
		t.Fatalf("probeBatches(19132) = %q, want %q", gotDefault, wantDefault)
	}
	gotCustom := probeBatches("play.example.com", 19135)
	wantCustom := [][]string{{"https://play.example.com:19135"}, {"http://play.example.com:19135"}}
	if !slices.EqualFunc(gotCustom, wantCustom, slices.Equal) {
		t.Fatalf("probeBatches(19135) = %q, want %q", gotCustom, wantCustom)
	}
	gotIPv6 := probeBatches("2001:db8::1", 19135)
	wantIPv6 := [][]string{{"https://[2001:db8::1]:19135"}, {"http://[2001:db8::1]:19135"}}
	if !slices.EqualFunc(gotIPv6, wantIPv6, slices.Equal) {
		t.Fatalf("probeBatches(IPv6) = %q, want %q", gotIPv6, wantIPv6)
	}
}

func TestProbeNetherNetPrefersHTTPSAndStatusOverWebsite(t *testing.T) {
	statusBody := `{"serverName":"Example","levelName":"World","version":"1.26.70","protocol":2259,"playerCount":5,"maxPlayerCount":100}`
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Scheme + "://" + r.URL.Host {
		case "https://play.example.com:19132":
			return httpResponse(http.StatusOK, "<html>not minecraft</html>"), nil
		case "https://play.example.com":
			return httpResponse(http.StatusOK, statusBody), nil
		default:
			return httpResponse(http.StatusNotFound, ""), nil
		}
	})}
	found, err := ProbeNetherNet(t.Context(), client, "play.example.com", 19132)
	if err != nil || found != "https://play.example.com" {
		t.Fatalf("ProbeNetherNet = (%q, %v), want https://play.example.com", found, err)
	}
}

func TestProbeNetherNetFallsBackToHTTPAndRespectsHeadStart(t *testing.T) {
	var httpCalled atomic.Bool
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme == "https" {
			return nil, errors.New("connection refused")
		}
		httpCalled.Store(true)
		return httpResponse(http.StatusOK, `{"serverName":"HTTP","levelName":"World"}`), nil
	})}
	network := NetherNetHTTP{HTTPClient: client, probeHeadStart: time.Second, probeTimeout: 5 * time.Second}
	selected, err := network.Select(t.Context(), "play.example.com:19135")
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	got := selected.(NetherNetHTTP)
	if got.URL != "http://play.example.com:19135" || !httpCalled.Load() {
		t.Fatalf("Select = %q (httpCalled=%v), want http://play.example.com:19135", got.URL, httpCalled.Load())
	}
}

func TestNetherNetHTTPProbeCacheRevalidatesAndForgetsOnFailure(t *testing.T) {
	var httpsCalls, httpCalls atomic.Int32
	var httpUp atomic.Bool
	httpUp.Store(true)
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme == "https" {
			httpsCalls.Add(1)
			return nil, errors.New("connection refused")
		}
		httpCalls.Add(1)
		if !httpUp.Load() {
			return nil, errors.New("down")
		}
		return httpResponse(http.StatusOK, `{"serverName":"Cached","levelName":"World"}`), nil
	})}
	cache := &ProbeCache{}
	network := NetherNetHTTP{HTTPClient: client, Probes: cache}

	if _, err := network.Select(t.Context(), "play.example.com:19135"); err != nil {
		t.Fatalf("first Select: %v", err)
	}
	if httpsCalls.Load() != 1 || httpCalls.Load() != 1 {
		t.Fatalf("first probe calls https=%d http=%d, want 1, 1", httpsCalls.Load(), httpCalls.Load())
	}
	// Second Select skips HTTPS and revalidates the cached HTTP URL directly.
	if _, err := network.Select(t.Context(), "play.example.com:19135"); err != nil {
		t.Fatalf("second Select: %v", err)
	}
	if httpsCalls.Load() != 1 || httpCalls.Load() != 2 {
		t.Fatalf("cached revalidation calls https=%d http=%d, want 1, 2", httpsCalls.Load(), httpCalls.Load())
	}
	// Failure clears the cache and returns ErrNoNetherNetEndpoint.
	httpUp.Store(false)
	if _, err := network.Select(t.Context(), "play.example.com:19135"); !errors.Is(err, ErrNoNetherNetEndpoint) {
		t.Fatalf("failing Select err = %v, want ErrNoNetherNetEndpoint", err)
	}
	if cache.lookup(probeKey{host: "play.example.com", port: 19135, protocol: int(DefaultProtocol.ID())}) != nil {
		t.Fatal("failed endpoint remained in cache")
	}
}

func TestNetherNetHTTPLoginAddressAppendsDialedPort(t *testing.T) {
	tests := []struct {
		url, address, want string
	}{
		{"https://play.example.com", "play.example.com:19132", "https://play.example.com:19132"},
		{"https://play.example.com", "play.example.com", "https://play.example.com:19132"},
		{"https://play.example.com:19132", "play.example.com:19132", "https://play.example.com:19132:19132"},
		{"http://127.0.0.1:25565", "127.0.0.1:25565", "http://127.0.0.1:25565:25565"},
	}
	for _, tc := range tests {
		if got := (NetherNetHTTP{URL: tc.url}).loginAddress(tc.address); got != tc.want {
			t.Errorf("loginAddress(%q, %q) = %q, want %q", tc.url, tc.address, got, tc.want)
		}
	}
}

func TestNetherNetHTTPStatusAndPingContext(t *testing.T) {
	want := endpoint.Status{
		ServerName:     "Status Server",
		LevelName:      "Lobby",
		Version:        "1.26.70",
		Protocol:       2259,
		PlayerCount:    12,
		MaxPlayerCount: 100,
	}
	body, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/join" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	defer server.Close()

	network := NetherNetHTTP{Probes: &ProbeCache{}}
	got, err := network.Status(t.Context(), server.Listener.Addr().String())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if got.ServerName != want.ServerName || got.PlayerCount != want.PlayerCount || got.MaxPlayerCount != want.MaxPlayerCount {
		t.Fatalf("Status = %+v, want %+v", got, want)
	}
	pong, err := network.PingContext(t.Context(), server.Listener.Addr().String())
	if err != nil {
		t.Fatalf("PingContext: %v", err)
	}
	parsed, err := ParsePong(pong)
	if err != nil || parsed.ServerName != want.ServerName || parsed.PlayerCount != want.PlayerCount {
		t.Fatalf("ParsePong(%q) = (%+v, %v)", pong, parsed, err)
	}
}

func TestNetherNetHTTPProbeReportsClientInfo(t *testing.T) {
	var seenQuery string
	var mu sync.Mutex
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme == "https" {
			return nil, errors.New("refused")
		}
		mu.Lock()
		seenQuery = r.URL.RawQuery
		mu.Unlock()
		return httpResponse(http.StatusOK, `{"serverName":"CI"}`), nil
	})}
	network := NetherNetHTTP{
		HTTPClient:      client,
		ProbeClientInfo: endpoint.ClientInfo{Version: "1.26.70", Protocol: 2259, Platform: int(protocol.DeviceIOS)},
	}
	if _, err := network.Select(t.Context(), "play.example.com:19135"); err != nil {
		t.Fatalf("Select: %v", err)
	}
	mu.Lock()
	q := seenQuery
	mu.Unlock()
	if !strings.Contains(q, "2259") {
		t.Fatalf("probe query %q missing protocol 2259", q)
	}
}

func TestNetherNetHTTPDialsOverLoopbackHTTPSignaling(t *testing.T) {
	api := loopbackNetherNetAPI()
	signaling := endpoint.HandlerConfig{Logger: slog.New(slog.DiscardHandler)}.New()
	listener, err := (nethernet.ListenConfig{
		API:            api,
		AllowAnonymous: true,
		Log:            slog.New(slog.DiscardHandler),
	}).Listen(signaling)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	server := httptest.NewServer(signaling)
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	network := NetherNetHTTP{
		NetherNet: NetherNet{
			Log:    slog.New(slog.DiscardHandler),
			Dialer: nethernet.Dialer{API: api, AllowIdentitylessServer: true},
		},
	}
	conn, err := network.DialContext(ctx, server.Listener.Addr().String())
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	_ = conn.Close()
}

func TestTransportErrorUnwrapsNetError(t *testing.T) {
	inner := &net.OpError{Op: "dial", Net: "tcp", Err: context.DeadlineExceeded}
	err := &TransportError{Network: NetherNetHTTP{}, Err: inner}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("errors.As(TransportError, net.Error) failed: %v", err)
	}
}
