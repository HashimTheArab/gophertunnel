package minecraft

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/df-mc/go-nethernet"
	"github.com/df-mc/go-nethernet/endpoint"
	"github.com/sandertv/gophertunnel/minecraft/protocol"
	"github.com/sandertv/gophertunnel/minecraft/protocol/login"
)

func TestProbeBatchesFollowVanillaOrder(t *testing.T) {
	t.Parallel()
	// Any port but 19132 is the only port asked.
	want := [][]string{{"https://example.com:19133"}, {"http://example.com:19133"}}
	if got := probeBatches("example.com", 19133); !reflect.DeepEqual(got, want) {
		t.Fatalf("probeBatches with port 19133 = %q, want %q", got, want)
	}
	// No port, or 19132, also asks the schemes' default ports.
	want = [][]string{{"https://example.com:19132", "https://example.com"}, {"http://example.com:19132", "http://example.com"}}
	for _, port := range []uint16{0, 19132} {
		if got := probeBatches("example.com", port); !reflect.DeepEqual(got, want) {
			t.Fatalf("probeBatches with port %d = %q, want %q", port, got, want)
		}
	}
	want = [][]string{{"https://[::1]:19132", "https://[::1]"}, {"http://[::1]:19132", "http://[::1]"}}
	for _, host := range []string{"::1", "[::1]"} {
		if got := probeBatches(host, 0); !reflect.DeepEqual(got, want) {
			t.Fatalf("probeBatches for IPv6 literal %q = %q, want %q", host, got, want)
		}
	}
}

// An IPv6 literal, with or without its port, is probed at a bracketed URL that can answer.
func TestNetherNetHTTPProbesIPv6Literal(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answerStatus(w)
	})}}
	server.Start()
	t.Cleanup(server.Close)

	selected, err := NetherNetHTTP{}.Select(t.Context(), listener.Addr().String())
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if n, ok := selected.(NetherNetHTTP); !ok || n.URL != server.URL {
		t.Fatalf("Select = %#v, want NetherNet at %q", selected, server.URL)
	}
	if host, port := splitServerAddress("[::1]"); host != "::1" || port != 0 {
		t.Fatalf("splitServerAddress([::1]) = %q, %d; want ::1 without a port", host, port)
	}
}

// Only failures release the next batch, so HTTP never starts behind an HTTPS answer.
func TestProbeBatchReleasesOnlyOnFailure(t *testing.T) {
	t.Parallel()
	released := func(ch <-chan struct{}) bool {
		select {
		case <-ch:
			return true
		default:
			return false
		}
	}
	b := newProbeBatch(2)
	b.fail()
	if released(b.failed) {
		t.Fatal("next batch released while a request is pending")
	}
	b.fail()
	if !released(b.failed) {
		t.Fatal("next batch held after every request failed")
	}
}

// The first endpoint of a batch to answer wins without waiting for one that never responds.
func TestProbeNetherNetFirstAnswerWins(t *testing.T) {
	t.Parallel()
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	t.Cleanup(hang.Close)
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answerStatus(w) }))
	t.Cleanup(ok.Close)

	start := time.Now()
	endpoint, _, _, err := probeNetherNet(t.Context(), probeHTTPClient(nil), [][]string{{hang.URL, ok.URL}}, time.Minute, time.Minute, endpoint.ClientConfig{}.New())
	if err != nil || endpoint != ok.URL {
		t.Fatalf("probeNetherNet = %q, %v; want %q", endpoint, err, ok.URL)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("probeNetherNet waited %v for the endpoint that never answers", elapsed)
	}
}

// HTTP is asked after the head start while HTTPS never answers, and not before it when only HTTPS on
// the game port has failed.
func TestProbeNetherNetAsksHTTPAfterTheHeadStart(t *testing.T) {
	t.Parallel()
	game := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answerStatus(w) }))
	t.Cleanup(game.Close)
	gameHTTPS := "https://" + game.Listener.Addr().String()
	silentGame, silent443, silent80 := "https://"+silentTCPAddress(t), "https://"+silentTCPAddress(t), "http://"+silentTCPAddress(t)
	const headStart = 300 * time.Millisecond

	for name, batches := range map[string][][]string{
		"https fails on the game port": {{gameHTTPS, silent443}, {game.URL, silent80}},
		"https never answers":          {{silentGame, silent443}, {game.URL, silent80}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			start := time.Now()
			found, _, _, err := probeNetherNet(t.Context(), probeHTTPClient(nil), batches, headStart, netherNetProbeTimeout, endpoint.ClientConfig{}.New())
			elapsed := time.Since(start)
			if err != nil || found != game.URL {
				t.Fatalf("probeNetherNet = %q, %v; want %q", found, err, game.URL)
			}
			if elapsed < headStart || elapsed > netherNetProbeTimeout/2 {
				t.Fatalf("probeNetherNet took %v, want HTTP asked at the %v head start", elapsed, headStart)
			}
		})
	}
}

// A refused 443 does not start port 80 early, so a website answering there cannot beat a slower
// HTTPS game port.
func TestProbeNetherNetHoldsDefaultPortHTTPForTheHeadStart(t *testing.T) {
	t.Parallel()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		answerStatus(w)
	}))
	t.Cleanup(secure.Close)
	var webRequests atomic.Int32
	web := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { webRequests.Add(1) }))
	t.Cleanup(web.Close)
	refused443, gameHTTP := "https://"+closedTCPAddress(t), "http://"+closedTCPAddress(t)

	batches := [][]string{{secure.URL, refused443}, {gameHTTP, web.URL}}
	endpoint, _, _, err := probeNetherNet(t.Context(), probeHTTPClient(secure.Client()), batches, time.Minute, 5*time.Second, endpoint.ClientConfig{}.New())
	if err != nil || endpoint != secure.URL {
		t.Fatalf("probeNetherNet = %q, %v; want %q", endpoint, err, secure.URL)
	}
	if n := webRequests.Load(); n != 0 {
		t.Fatalf("port 80 asked %d times before the HTTPS batch finished or the head start passed", n)
	}
}

// HTTPS wins whenever its 2xx arrives first, and HTTP whenever its own does: a later answer is
// discarded, even over HTTPS.
func TestProbeNetherNetFirstSuccessWins(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		httpsDelay time.Duration
		headStart  time.Duration
		httpStatus int
		wantHTTPS  bool
		httpAsked  bool
	}{
		"https before the head start":       {headStart: time.Minute, httpStatus: http.StatusOK, wantHTTPS: true},
		"https after http fails":            {httpsDelay: 200 * time.Millisecond, headStart: 10 * time.Millisecond, httpStatus: http.StatusNotFound, wantHTTPS: true, httpAsked: true},
		"http answers first after the head": {httpsDelay: time.Minute, headStart: 10 * time.Millisecond, httpStatus: http.StatusOK, httpAsked: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-time.After(test.httpsDelay):
					answerStatus(w)
				case <-r.Context().Done():
				}
			}))
			t.Cleanup(secure.Close)
			var httpRequests atomic.Int32
			plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				httpRequests.Add(1)
				w.WriteHeader(test.httpStatus)
				answerStatus(w)
			}))
			t.Cleanup(plain.Close)

			endpoint, _, _, err := probeNetherNet(t.Context(), probeHTTPClient(secure.Client()), [][]string{{secure.URL}, {plain.URL}}, test.headStart, 5*time.Second, endpoint.ClientConfig{}.New())
			want := plain.URL
			if test.wantHTTPS {
				want = secure.URL
			}
			if err != nil || endpoint != want {
				t.Fatalf("probeNetherNet = %q, %v; want %q", endpoint, err, want)
			}
			if asked := httpRequests.Load() > 0; asked != test.httpAsked {
				t.Fatalf("HTTP asked = %v, want %v", asked, test.httpAsked)
			}
		})
	}
}

func TestProbeNetherNetPrefersHTTPS(t *testing.T) {
	t.Parallel()
	var requests []string
	var mu sync.Mutex
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		mu.Unlock()
		answerStatus(w)
	}))
	t.Cleanup(server.Close)
	host, port := serverHostPort(t, server.Listener.Addr())

	endpoint, err := ProbeNetherNet(t.Context(), server.Client(), host, port)
	if err != nil {
		t.Fatalf("ProbeNetherNet: %v", err)
	}
	if want := fmt.Sprintf("https://%s:%d", host, port); endpoint != want {
		t.Fatalf("endpoint = %q, want %q", endpoint, want)
	}
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(requests, []string{"GET /v1/join"}) {
		t.Fatalf("requests = %q, want one GET /v1/join", requests)
	}
}

// A plain-HTTP endpoint fails the HTTPS handshake and answers the HTTP candidate.
func TestProbeNetherNetFallsBackToHTTP(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answerStatus(w)
	}))
	t.Cleanup(server.Close)
	host, port := serverHostPort(t, server.Listener.Addr())

	endpoint, err := ProbeNetherNet(t.Context(), nil, host, port)
	if err != nil {
		t.Fatalf("ProbeNetherNet: %v", err)
	}
	if want := fmt.Sprintf("http://%s:%d", host, port); endpoint != want {
		t.Fatalf("endpoint = %q, want %q", endpoint, want)
	}
}

func TestProbeNetherNetRejectsNonSuccessStatus(t *testing.T) {
	t.Parallel()
	for _, status := range []int{http.StatusFound, http.StatusNotFound, http.StatusBadRequest} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if status == http.StatusFound {
				http.Redirect(w, r, "/elsewhere", status)
				return
			}
			w.WriteHeader(status)
		}))
		host, port := serverHostPort(t, server.Listener.Addr())
		if endpoint, err := ProbeNetherNet(t.Context(), nil, host, port); err == nil {
			t.Errorf("status %d: endpoint %q, want no answer", status, endpoint)
		}
		server.Close()
	}
}

func TestProbeNetherNetGivesUpAtTimeout(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	host, port := serverHostPort(t, server.Listener.Addr())

	start := time.Now()
	_, _, _, err := probeNetherNet(t.Context(), probeHTTPClient(nil), probeBatches(host, port), 50*time.Millisecond, 150*time.Millisecond, endpoint.ClientConfig{}.New())
	if err == nil {
		t.Fatal("probe answered a server that never responds")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("probe took %v, want it bounded by its timeout", elapsed)
	}
}

// A 2xx whose body never finishes, however much of it arrives, must not select NetherNet once the
// probe has timed out.
func TestProbeNetherNetRejectsStalledBody(t *testing.T) {
	t.Parallel()
	for _, sent := range []int{0, 1<<20 + 1} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", strconv.Itoa(sent+10))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(make([]byte, sent))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}))
		host, port := serverHostPort(t, server.Listener.Addr())
		if endpoint, _, _, err := probeNetherNet(t.Context(), probeHTTPClient(nil), probeBatches(host, port), 50*time.Millisecond, 300*time.Millisecond, endpoint.ClientConfig{}.New()); err == nil {
			t.Errorf("stalled body after %d bytes answered at %q", sent, endpoint)
		}
		server.Close()
	}
}

// A server that answers no probe request fails once the probe times out.
func TestNetherNetHTTPFailsWhenNothingAnswers(t *testing.T) {
	t.Parallel()
	network := NetherNetHTTP{probeHeadStart: 20 * time.Millisecond, probeTimeout: 200 * time.Millisecond}
	start := time.Now()
	if selected, err := network.Select(t.Context(), silentTCPAddress(t)); !errors.Is(err, ErrNoNetherNetEndpoint) {
		t.Fatalf("Select = %#v, %v; want ErrNoNetherNetEndpoint", selected, err)
	}
	if elapsed := time.Since(start); elapsed > network.probeTimeout+time.Second {
		t.Fatalf("Select took %v, want failure at the %v probe timeout", elapsed, network.probeTimeout)
	}
}

// A failed dial through a cached answer drops it so the next Select probes again.
func TestNetherNetHTTPReprobesAfterFailedDial(t *testing.T) {
	t.Parallel()
	var probes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			probes.Add(1)
			answerStatus(w)
			return
		}
		http.Error(w, "no session", http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)
	cache := &ProbeCache{}
	network := NetherNetHTTP{Probes: cache, NetherNet: NetherNet{Log: slog.New(slog.DiscardHandler)}}
	address := server.Listener.Addr().String()
	host, port := splitServerAddress(address)
	key := probeKey{host: host, port: port, protocol: int(DefaultProtocol.ID())}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if _, err := network.Select(ctx, address); err != nil {
		t.Fatalf("Select: %v", err)
	}
	if cache.lookup(key) == nil {
		t.Fatal("Select did not cache the endpoint")
	}
	if conn, err := network.DialContext(ctx, address); err == nil {
		_ = conn.Close()
		t.Fatal("dial succeeded, want the NetherNet failure")
	}
	if cache.lookup(key) != nil {
		t.Fatal("failed dial kept the cached answer")
	}
	before := probes.Load()
	if _, err := network.Select(ctx, address); err != nil {
		t.Fatalf("Select after failed dial: %v", err)
	}
	if probes.Load() == before {
		t.Fatal("Select after a failed dial did not probe again")
	}
}

// A failed Dialer dial over NetherNetHTTP names the transport it used, keeping its error text.
func TestDialerNamesTheTransportOfAFailedNetherNetHTTPDial(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			answerStatus(w)
			return
		}
		http.Error(w, "no session", http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	network := NetherNetHTTP{NetherNet: NetherNet{Log: slog.New(slog.DiscardHandler)}}
	_, err := Dialer{}.DialContextNetwork(ctx, network, server.Listener.Addr().String())
	transportErr, ok := errors.AsType[*TransportError](err)
	if !ok {
		t.Fatalf("dial error %v does not name its transport", err)
	}
	if _, ok := transportErr.Network.(NetherNetHTTP); !ok || err.Error() != transportErr.Err.Error() {
		t.Fatalf("dial error names %T as %q, want NetherNetHTTP and the unwrapped text", transportErr.Network, err)
	}
}

// A timeout wrapped in a TransportError is still found as a timing-out net.Error through Unwrap.
func TestTransportErrorUnwrapsNetError(t *testing.T) {
	t.Parallel()
	var err error = &TransportError{Network: NetherNetHTTP{}, Err: &net.OpError{Op: "read", Net: "udp", Err: os.ErrDeadlineExceeded}}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("wrapped timeout %v is not found as a timing-out net.Error", err)
	}
	if transportErr, ok := errors.AsType[*TransportError](err); !ok || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("wrapped timeout lost its transport or cause")
	} else if _, ok := transportErr.Network.(NetherNetHTTP); !ok {
		t.Fatalf("wrapped timeout names %T, want NetherNetHTTP", transportErr.Network)
	}
}

// A slow dial failing on an old answer keeps the answer another Select stored since.
func TestNetherNetHTTPFailedDialKeepsNewerAnswer(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answerStatus(w)
	}))
	t.Cleanup(server.Close)
	cache := &ProbeCache{}
	network := NetherNetHTTP{Probes: cache}
	address := server.Listener.Addr().String()
	host, port := splitServerAddress(address)
	key := probeKey{host: host, port: port, protocol: int(DefaultProtocol.ID())}
	resolve := func() NetherNetHTTP {
		t.Helper()
		selected, err := network.resolve(t.Context(), address)
		if err != nil {
			t.Fatal(err)
		}
		return selected
	}

	slow, failed := resolve(), resolve()
	if _, err := failed.dial(t.Context(), address, func(NetherNet, string) (net.Conn, error) {
		return nil, errors.New("unreachable")
	}); err == nil {
		t.Fatal("dial succeeded, want the failure")
	}
	if cache.lookup(key) != nil {
		t.Fatal("failed dial kept the old answer in cache")
	}
	resolve()
	newer := cache.lookup(key)
	if newer == nil {
		t.Fatal("Select did not store a newer answer")
	}
	if _, err := slow.dial(t.Context(), address, func(NetherNet, string) (net.Conn, error) {
		return nil, errors.New("unreachable")
	}); err == nil {
		t.Fatal("dial succeeded, want the failure")
	}
	if got := cache.lookup(key); got != newer {
		t.Fatalf("cache entry after old answer failed = %#v, want newer %#v", got, newer)
	}
}

func TestNetherNetHTTPSelectsEndpointWhenProbeAnswers(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answerStatus(w)
	}))
	t.Cleanup(server.Close)

	selected, err := NetherNetHTTP{}.Select(t.Context(), server.Listener.Addr().String())
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	netherNet, ok := selected.(NetherNetHTTP)
	if !ok {
		t.Fatalf("selected %T, want NetherNet over HTTP signaling", selected)
	}
	if netherNet.URL != server.URL {
		t.Fatalf("URL = %q, want %q", netherNet.URL, server.URL)
	}
	if _, ok := selected.(identityProviderDialer); !ok {
		t.Fatal("selected NetherNet cannot present the login identity")
	}
}

func TestNetherNetHTTPSelectStopsWithContext(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (NetherNetHTTP{}).Select(ctx, closedTCPAddress(t)); !errors.Is(err, context.Canceled) {
		t.Fatalf("Select error = %v, want context.Canceled", err)
	}
}

func TestNetherNetHTTPDialsOverHTTPSignaling(t *testing.T) {
	t.Parallel()
	signaling := endpoint.HandlerConfig{Logger: slog.New(slog.DiscardHandler)}.New()
	t.Cleanup(func() { _ = signaling.Close() })
	listener, err := (nethernet.ListenConfig{AllowAnonymous: true, DisableTrickleICE: true}).Listen(signaling)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	server := httptest.NewServer(signaling)
	t.Cleanup(server.Close)

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			t.Errorf("Accept: %v", err)
			close(accepted)
			return
		}
		accepted <- conn
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	network := NetherNetHTTP{NetherNet: NetherNet{Dialer: nethernet.Dialer{AllowIdentitylessServer: true}}}
	client, err := network.DialContext(ctx, server.Listener.Addr().String())
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if _, ok := client.(*nethernet.Conn); !ok {
		t.Fatalf("dialed %T, want a NetherNet connection", client)
	}
	conn := <-accepted
	if conn == nil {
		t.FailNow()
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := client.Write([]byte("hello")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, 16)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := conn.Read(buf)
	if err != nil || !bytes.Equal(buf[:n], []byte("hello")) {
		t.Fatalf("server read %q, %v; want hello", buf[:n], err)
	}
}

func serverHostPort(t *testing.T, addr net.Addr) (string, uint16) {
	t.Helper()
	host, portText, err := net.SplitHostPort(addr.String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	return host, uint16(port)
}

// closedTCPAddress returns a loopback address with no TCP listener.
func closedTCPAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	return address
}

// silentTCPAddress returns a loopback address that completes TCP handshakes and never answers.
func silentTCPAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener.Addr().String()
}

// Probe answers are keyed like vanilla's: the host case-insensitively and the port exactly as given.
func TestNetherNetHTTPProbeCacheKeyMatchesVanilla(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(server.Close)
	cache := &ProbeCache{}
	cache.store(probeKey{host: "play.example.com", port: 19132, protocol: int(DefaultProtocol.ID())}, server.URL, false)

	selected, err := NetherNetHTTP{Probes: cache}.Select(t.Context(), "Play.Example.COM:19132")
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if n, ok := selected.(NetherNetHTTP); !ok || n.URL != server.URL {
		t.Fatalf("Select = %#v, want the answer cached for the lower-cased host", selected)
	}
	if cache.lookup(probeKey{host: "play.example.com", port: 0, protocol: int(DefaultProtocol.ID())}) != nil {
		t.Fatal("an address without a port shared the 19132 answer")
	}
}

// A remembered NetherNet URL is still asked before the join, as vanilla does.
func TestNetherNetHTTPProbesCachedEndpointBeforeJoin(t *testing.T) {
	t.Parallel()
	var probes int
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		probes++
		mu.Unlock()
	}))
	t.Cleanup(server.Close)
	address := closedTCPAddress(t)
	host, port := splitServerAddress(address)
	cache := &ProbeCache{}
	cache.store(probeKey{host: host, port: port, protocol: int(DefaultProtocol.ID())}, server.URL, false)

	selected, err := NetherNetHTTP{Probes: cache}.Select(t.Context(), address)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if n, ok := selected.(NetherNetHTTP); !ok || n.URL != server.URL {
		t.Fatalf("Select = %#v, want NetherNet at the cached %q", selected, server.URL)
	}
	mu.Lock()
	defer mu.Unlock()
	if probes != 1 {
		t.Fatalf("cached URL was asked %d times, want 1", probes)
	}
}

// A remembered NetherNet URL that no longer answers fails and is forgotten.
func TestNetherNetHTTPForgetsCachedEndpointThatStopsAnswering(t *testing.T) {
	t.Parallel()
	address := closedTCPAddress(t)
	host, port := splitServerAddress(address)
	key := probeKey{host: host, port: port, protocol: int(DefaultProtocol.ID())}
	cache := &ProbeCache{}
	cache.store(key, "http://"+closedTCPAddress(t), false)

	if selected, err := (NetherNetHTTP{Probes: cache}).Select(t.Context(), address); !errors.Is(err, ErrNoNetherNetEndpoint) {
		t.Fatalf("Select = %#v, %v; want ErrNoNetherNetEndpoint", selected, err)
	}
	if entry := cache.lookup(key); entry != nil {
		t.Fatalf("failed endpoint still remembered: %#v", entry)
	}
}

// A login names the server by the probed URL followed by the dialed port, as vanilla does, so a
// URL with its own port repeats it.
func TestNetherNetHTTPLoginAddressAppendsTheDialedPort(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ url, address, want string }{
		{"http://play.example.com:19132", "play.example.com:19132", "http://play.example.com:19132:19132"},
		{"https://play.example.com", "play.example.com:19132", "https://play.example.com:19132"},
		{"https://play.example.com", "play.example.com", "https://play.example.com:19132"},
		{"https://[::1]:19133", "[::1]:19133", "https://[::1]:19133:19133"},
		{"http://127.0.0.1:19133", "unused:1", "http://127.0.0.1:19133:19133"},
		{"http://fixture.test?realm=example", "unused:1", "http://fixture.test:1?realm=example"},
	} {
		if got := (NetherNetHTTP{URL: c.url}).loginAddress(c.address); got != c.want {
			t.Errorf("loginAddress(%q) with URL %q = %q, want %q", c.address, c.url, got, c.want)
		}
	}
}

// A Dialer joining by address names the endpoint the probe chose in its login, as vanilla does.
func TestDialerSendsChosenEndpointAsServerAddress(t *testing.T) {
	t.Parallel()
	signaling := endpoint.HandlerConfig{Logger: slog.New(slog.DiscardHandler)}.New()
	t.Cleanup(func() { _ = signaling.Close() })
	server := httptest.NewServer(signaling)
	t.Cleanup(server.Close)
	listener, err := ListenConfig{AuthenticationDisabled: true, ErrorLog: slog.New(slog.DiscardHandler)}.ListenNetwork(NetherNet{
		Signaling:    signaling,
		ListenConfig: nethernet.ListenConfig{AllowAnonymous: true},
	}, signaling.NetworkID())
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	accepted := make(chan *Conn, 1)
	go func() {
		c, err := listener.Accept()
		if err != nil {
			close(accepted)
			return
		}
		accepted <- c.(*Conn)
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	network := NetherNetHTTP{NetherNet: NetherNet{Dialer: nethernet.Dialer{AllowIdentitylessServer: true}}}
	go func() {
		if conn, err := (Dialer{}).DialContextNetwork(ctx, network, server.Listener.Addr().String()); err == nil {
			_ = conn.Close()
		}
	}()
	select {
	case conn := <-accepted:
		if conn == nil {
			t.Fatal("listener stopped before a client joined")
		}
		t.Cleanup(func() { _ = conn.Close() })
		_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
		if got, want := conn.ClientData().ServerAddress, server.URL+":"+port; got != want {
			t.Fatalf("login ServerAddress = %q, want %q", got, want)
		}
	case <-ctx.Done():
		t.Fatal("no client joined over NetherNet")
	}
}

// netherNetHTTPServer serves a NetherNet listener behind HTTP signaling and counts the GET
// /v1/join requests probes send to it.
func netherNetHTTPServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	signaling := endpoint.HandlerConfig{Logger: slog.New(slog.DiscardHandler)}.New()
	t.Cleanup(func() { _ = signaling.Close() })
	listener, err := (nethernet.ListenConfig{AllowAnonymous: true, DisableTrickleICE: true, Log: slog.New(slog.DiscardHandler)}).Listen(signaling)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	probes := new(atomic.Int32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			probes.Add(1)
		}
		signaling.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	return server, probes
}

var openNetherNet = NetherNet{Dialer: nethernet.Dialer{AllowIdentitylessServer: true}, Log: slog.New(slog.DiscardHandler)}

// A set URL is dialed as is: nothing is probed and the dial address is ignored.
func TestNetherNetHTTPDialsItsURLWithoutProbing(t *testing.T) {
	t.Parallel()
	server, probes := netherNetHTTPServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	network := NetherNetHTTP{URL: server.URL, NetherNet: openNetherNet}
	if selected, err := network.Select(ctx, "unused:1"); err != nil || selected.(NetherNetHTTP).URL != server.URL {
		t.Fatalf("Select = %#v, %v; want the network unchanged", selected, err)
	}
	conn, err := network.DialContext(ctx, closedTCPAddress(t))
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	_ = conn.Close()
	if _, ok := conn.(*nethernet.Conn); !ok {
		t.Fatalf("dialed %T, want a NetherNet connection", conn)
	}
	if n := probes.Load(); n != 0 {
		t.Fatalf("sent %d probe requests, want none", n)
	}
}

// Without a URL the dial address is probed for the endpoint, which is then dialed.
func TestNetherNetHTTPProbesTheAddressWithoutURL(t *testing.T) {
	t.Parallel()
	server, probes := netherNetHTTPServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	network := NetherNetHTTP{NetherNet: openNetherNet}
	selected, err := network.Select(ctx, server.Listener.Addr().String())
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if n, ok := selected.(NetherNetHTTP); !ok || n.URL != server.URL {
		t.Fatalf("Select = %#v, want the probed %q", selected, server.URL)
	}
	conn, err := network.DialContext(ctx, server.Listener.Addr().String())
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	_ = conn.Close()
	if probes.Load() == 0 {
		t.Fatal("dial without a URL sent no probe")
	}
}

// A warm dial still sends the new client's GET, without racing the other ports.
func TestNetherNetHTTPRevalidatesEndpoint(t *testing.T) {
	t.Parallel()
	var https atomic.Int32
	var ids []string
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme == "https" {
			https.Add(1)
			return nil, errors.New("no TLS")
		}
		ids = append(ids, r.URL.Query().Get("id"))
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	})}
	network := NetherNetHTTP{HTTPClient: client, Probes: &ProbeCache{}}
	const address = "example.com:19133"
	for i := range 2 {
		selected, err := network.resolve(t.Context(), address)
		if err != nil {
			t.Fatal(err)
		}
		if selected.URL != "http://"+address || len(ids) != i+1 || ids[i] != selected.probeClient.NetworkID() {
			t.Fatalf("probe %d: URL %q, IDs %v", i, selected.URL, ids)
		}
	}
	if ids[0] == ids[1] || https.Load() != 1 {
		t.Fatalf("probe IDs %v, HTTPS requests %d", ids, https.Load())
	}
}

func TestNetherNetHTTPForgetsOnlyFailedEndpoints(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { answerStatus(w) }))
	t.Cleanup(server.Close)
	address := server.Listener.Addr().String()
	host, port := splitServerAddress(address)
	cache := &ProbeCache{}
	key := probeKey{host: host, port: port, protocol: int(DefaultProtocol.ID())}
	stale := cache.store(key, "http://"+closedTCPAddress(t), true)
	network := NetherNetHTTP{Probes: cache}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := network.DialContext(cancelled, address); !errors.Is(err, context.Canceled) || cache.lookup(key) != stale {
		t.Fatalf("cancelled probe: %v, entry %v", err, cache.lookup(key))
	}
	if _, err := network.Select(t.Context(), address); !errors.Is(err, ErrNoNetherNetEndpoint) || cache.lookup(key) != nil {
		t.Fatalf("stale probe: %v, entry %v", err, cache.lookup(key))
	}
	selected, err := network.resolve(t.Context(), address)
	if err != nil || selected.URL != server.URL || cache.lookup(key) == nil {
		t.Fatalf("new endpoint: %q, %v", selected.URL, err)
	}
	_, err = selected.dial(t.Context(), address, func(NetherNet, string) (net.Conn, error) { return nil, io.EOF })
	if !errors.Is(err, io.EOF) || cache.lookup(key) != nil {
		t.Fatalf("failed dial: %v, entry %v", err, cache.lookup(key))
	}
}

func TestNetherNetHTTPFailedProbeKeepsCause(t *testing.T) {
	t.Parallel()
	cause := errors.New("address denied")
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, cause })}
	cache := &ProbeCache{}
	network := NetherNetHTTP{Probes: cache, HTTPClient: client}
	if _, err := network.Select(t.Context(), "example.com:19133"); !errors.Is(err, cause) || !errors.Is(err, ErrNoNetherNetEndpoint) || len(cache.entries) != 0 {
		t.Fatalf("failed Select: %v, cache %v", err, cache.entries)
	}
	if _, err := network.Status(t.Context(), "example.com:19133"); !errors.Is(err, cause) || !errors.Is(err, ErrNoNetherNetEndpoint) || len(cache.entries) != 0 {
		t.Fatalf("failed Status: %v, cache %v", err, cache.entries)
	}
}

// Two cold probes may finish in either order and fail their dials independently.
func TestProbeCacheLateResultKeepsConcurrentAnswer(t *testing.T) {
	t.Parallel()
	cache := &ProbeCache{}
	key := probeKey{host: "example.com", port: 19132}
	first := cache.store(key, "https://example.com", true)
	late := probeChoice{cache: cache, key: key, entry: cache.store(key, "http://example.com:19132", true)}
	late.forgetAfter(io.EOF)
	if cache.lookup(key) != first {
		t.Fatal("a late probe displaced the other dial's answer")
	}
	first.expires = time.Now().Add(-time.Second)
	if cache.lookup(key) != nil {
		t.Fatal("expired endpoint was reused")
	}
	next := cache.store(key, "https://example.com:19132", true)
	probeChoice{cache: cache, key: key, entry: first}.forgetAfter(io.EOF)
	if cache.lookup(key) != next {
		t.Fatal("an expired dial dropped its replacement")
	}
}

// A Dialer whose NetherNetHTTP finds no endpoint still names NetherNet as the failed transport.
func TestDialerNamesNetherNetHTTPWhenNoEndpointAnswers(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for _, network := range []Network{NetherNetHTTP{NetherNet: openNetherNet}, &NetherNetHTTP{NetherNet: openNetherNet}} {
		_, err := (Dialer{}).DialContextNetwork(ctx, network, closedTCPAddress(t))
		transportErr, ok := errors.AsType[*TransportError](err)
		if !ok {
			t.Fatalf("%T: dial error = %v, want a TransportError", network, err)
		}
		if _, ok := transportErr.Network.(NetherNetHTTP); !ok {
			t.Fatalf("%T: failed transport = %T, want NetherNetHTTP", network, transportErr.Network)
		}
		if !errors.Is(err, ErrNoNetherNetEndpoint) {
			t.Fatalf("%T: dial error = %v, want ErrNoNetherNetEndpoint", network, err)
		}
	}
}

// A server that answers NetherNet HTTP signaling reports the status its endpoint serves, and
// the probe answer is kept for the join.
func TestNetherNetHTTPPingsServer(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"name":"Unstable world","protocol":2225,"version":"1.26.60","level":"2","players":4,"maxPlayers":50,"gameType":0}`)
	}))
	t.Cleanup(server.Close)
	probes := &ProbeCache{}
	address := server.Listener.Addr().String()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	pong, err := NetherNetHTTP{Probes: probes}.PingContext(ctx, address)
	if err != nil {
		t.Fatalf("PingContext: %v", err)
	}
	got, err := ParsePongAdvertisement(pong)
	if err != nil {
		t.Fatalf("ParsePongAdvertisement(%q): %v", pong, err)
	}
	if got.MOTD != "Unstable world" || got.ProtocolVersion != 2225 || got.VersionName != "1.26.60" || got.PlayerCount != 4 || got.MaxPlayerCount != 50 {
		t.Fatalf("PingContext advertised %+v, want the endpoint's status", got)
	}
	host, port := splitServerAddress(address)
	if entry := probes.lookup(probeKey{host: host, port: port, protocol: int(DefaultProtocol.ID())}); entry == nil || entry.endpoint != server.URL {
		t.Fatalf("probe answer = %#v, want %q kept for the join", entry, server.URL)
	}
}

// An endpoint that answers without a status is no answer.
func TestNetherNetHTTPPingFailsWithoutStatus(t *testing.T) {
	t.Parallel()
	for _, body := range []string{"", "{}", "null"} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(server.Close)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		pong, err := (NetherNetHTTP{}).PingContext(ctx, server.Listener.Addr().String())
		cancel()
		if err == nil {
			t.Fatalf("PingContext with status body %q = %q, want an error for an empty status", body, pong)
		}
	}
}

// Cancelling a ping without a deadline ends it promptly.
func TestNetherNetHTTPPingStopsWhenCancelled(t *testing.T) {
	t.Parallel()
	address := silentTCPAddress(t)
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(100*time.Millisecond, cancel)

	done := make(chan error, 1)
	go func() {
		_, err := (NetherNetHTTP{}).PingContext(ctx, address)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("PingContext = %v, want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("PingContext kept waiting after its context was cancelled")
	}
}

// The probe GET carries the vanilla query in its key order, and stays bare for a client with no info.
func TestProbeNetherNetSendsClientInfoQuery(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		info      endpoint.ClientInfo
		wantQuery string
	}{
		"client info":          {endpoint.ClientInfo{Version: "1.26.60", Protocol: 2225, Platform: 1}, "version=1.26.60&protocol=2225&platform=1&id=9876543210"},
		"zero info stays bare": {endpoint.ClientInfo{}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var mu sync.Mutex
			var gotQuery string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				gotQuery = r.URL.RawQuery
				mu.Unlock()
			}))
			t.Cleanup(server.Close)

			probe := endpoint.ClientConfig{NetworkID: "9876543210", ClientInfo: test.info}.New()
			found, _, _, err := probeNetherNet(t.Context(), probeHTTPClient(nil), [][]string{{server.URL}}, time.Minute, time.Minute, probe)
			if err != nil || found != server.URL {
				t.Fatalf("probeNetherNet = %q, %v; want %q", found, err, server.URL)
			}
			mu.Lock()
			defer mu.Unlock()
			if gotQuery != test.wantQuery {
				t.Fatalf("probe query = %q, want %q", gotQuery, test.wantQuery)
			}
		})
	}
}

// The Dialer's client info fills the unset fields of ProbeClientInfo and leaves set ones alone.
func TestNetherNetHTTPWithProbeClientInfo(t *testing.T) {
	t.Parallel()
	dial := endpoint.ClientInfo{Version: "1.26.60", Protocol: 2225, Platform: 1}
	if got := (NetherNetHTTP{}).withProbeClientInfo(dial).(NetherNetHTTP).ProbeClientInfo; got != dial {
		t.Fatalf("unset ProbeClientInfo = %+v, want it filled with %+v", got, dial)
	}
	set := endpoint.ClientInfo{Version: "1.26.50", Protocol: 2200, Platform: 7}
	if got := (NetherNetHTTP{ProbeClientInfo: set}).withProbeClientInfo(dial).(NetherNetHTTP).ProbeClientInfo; got != set {
		t.Fatalf("configured ProbeClientInfo = %+v, want it kept as %+v", got, set)
	}
	partial := endpoint.ClientInfo{Version: "1.26.50"}
	want := endpoint.ClientInfo{Version: "1.26.50", Protocol: 2225, Platform: 1}
	if got := (NetherNetHTTP{ProbeClientInfo: partial}).withProbeClientInfo(dial).(NetherNetHTTP).ProbeClientInfo; got != want {
		t.Fatalf("partial ProbeClientInfo = %+v, want %+v", got, want)
	}
	if got := (NetherNetHTTP{ProbeClientInfo: partial}).probeClientInfo(); !got.Valid() {
		t.Fatalf("partial ProbeClientInfo reports %+v, want every field set", got)
	}
}

// A Dialer reports its client on the probe a NetherNetHTTP with no URL sends.
func TestDialerFillsNetherNetHTTPProbeClientInfo(t *testing.T) {
	t.Parallel()
	got := make(chan url.Values, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			select {
			case got <- r.URL.Query():
			default:
			}
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	d := Dialer{Protocol: DefaultProtocol, ClientData: login.ClientData{GameVersion: "1.99.0", DeviceOS: protocol.DeviceIOS}}
	go func() { _, _ = d.DialContextNetwork(ctx, NetherNetHTTP{}, server.Listener.Addr().String()) }()
	select {
	case q := <-got:
		if q.Get("version") != "1.99.0" || q.Get("platform") != strconv.Itoa(int(protocol.DeviceIOS)) {
			t.Fatalf("probe query = %v, want the Dialer's version and platform", q)
		}
	case <-ctx.Done():
		t.Fatal("the Dialer sent no probe")
	}
}

// Clients on one protocol share probe answers whatever their version or platform.
func TestProbeCacheKeyIgnoresVersionAndPlatform(t *testing.T) {
	t.Parallel()
	android := rememberedChoice(nil, "Play.Example.com", 19132, endpoint.ClientInfo{Version: "1.26.60", Protocol: 2225, Platform: 1})
	ios := rememberedChoice(nil, "play.example.com", 19132, endpoint.ClientInfo{Version: "1.26.61", Protocol: 2225, Platform: 2})
	if android.key != ios.key {
		t.Fatalf("keys %+v and %+v differ, want one answer per protocol", android.key, ios.key)
	}
}

// A server that refuses one protocol's probe is still probed for another sharing the cache.
func TestNetherNetHTTPProbeCacheKeysByClientInfo(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("protocol") != "2225" {
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	probes := new(ProbeCache)
	old := NetherNetHTTP{Probes: probes, ProbeClientInfo: endpoint.ClientInfo{Version: "1.26.50", Protocol: 2200, Platform: 1}}
	if network, err := old.Select(t.Context(), server.Listener.Addr().String()); !errors.Is(err, ErrNoNetherNetEndpoint) {
		t.Fatalf("outdated client Select = %T, %v; want ErrNoNetherNetEndpoint", network, err)
	}
	current := old
	current.ProbeClientInfo.Protocol = 2225
	if network, err := current.Select(t.Context(), server.Listener.Addr().String()); err != nil {
		t.Fatalf("current client Select = %T, %v; want NetherNet", network, err)
	} else if n, ok := network.(NetherNetHTTP); !ok || n.URL != server.URL {
		t.Fatalf("current client Select = %#v, want NetherNetHTTP at %q", network, server.URL)
	}
}

// The network ID the probe announces as its id is the one the NetherNet offer POSTs to.
func TestNetherNetHTTPProbeIDReachesOfferPost(t *testing.T) {
	t.Parallel()
	signaling := endpoint.HandlerConfig{Logger: slog.New(slog.DiscardHandler)}.New()
	t.Cleanup(func() { _ = signaling.Close() })
	listener, err := (nethernet.ListenConfig{AllowAnonymous: true, DisableTrickleICE: true, Log: slog.New(slog.DiscardHandler)}).Listen(signaling)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	var mu sync.Mutex
	var getID, postPath string
	posted := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			mu.Lock()
			getID = r.URL.Query().Get("id")
			mu.Unlock()
		case http.MethodPost:
			mu.Lock()
			postPath = r.URL.Path
			mu.Unlock()
			select {
			case posted <- struct{}{}:
			default:
			}
		}
		signaling.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)

	network := NetherNetHTTP{
		ProbeClientInfo: endpoint.ClientInfo{Version: "1.26.60", Protocol: 2225, Platform: 1},
		NetherNet:       openNetherNet,
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	go func() {
		if conn, err := network.DialContext(ctx, server.Listener.Addr().String()); err == nil {
			_ = conn.Close()
		}
	}()
	select {
	case <-posted:
	case <-ctx.Done():
		t.Fatal("no offer POST arrived before the deadline")
	}
	mu.Lock()
	defer mu.Unlock()
	if getID == "" {
		t.Fatal("probe GET carried no id")
	}
	if want := "/v1/join/" + getID; postPath != want {
		t.Fatalf("offer POST path = %q, want %q matching the probe id", postPath, want)
	}
}

// A Dialer joining by address reports on the probe the same version and platform its login sends.
func TestDialerFillsProbeClientInfo(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		gameVersion  string
		deviceOS     protocol.DeviceOS
		wantVersion  string
		wantPlatform protocol.DeviceOS
	}{
		"login defaults":  {"", 0, DefaultProtocol.Ver(), protocol.DeviceAndroid},
		"explicit values": {"1.99.0", protocol.DeviceIOS, "1.99.0", protocol.DeviceIOS},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := make(chan url.Values, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					select {
					case got <- r.URL.Query():
					default:
					}
				}
				http.NotFound(w, r)
			}))
			t.Cleanup(server.Close)

			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			d := Dialer{Protocol: DefaultProtocol, ClientData: login.ClientData{GameVersion: test.gameVersion, DeviceOS: test.deviceOS}}
			go func() {
				if conn, err := d.DialContextNetwork(ctx, NetherNetHTTP{}, server.Listener.Addr().String()); err == nil {
					_ = conn.Close()
				}
			}()
			select {
			case q := <-got:
				cancel()
				want := url.Values{
					"version":  {test.wantVersion},
					"protocol": {strconv.Itoa(int(DefaultProtocol.ID()))},
					"platform": {strconv.Itoa(int(test.wantPlatform))},
				}
				for key, value := range want {
					if q.Get(key) != value[0] {
						t.Fatalf("probe %s = %q, want %q", key, q.Get(key), value[0])
					}
				}
				if q.Get("id") == "" {
					t.Fatal("probe carried no id")
				}
			case <-ctx.Done():
				t.Fatal("the Dialer sent no probe")
			}
		})
	}
}

// A NetherNetHTTP with no ProbeClientInfo reports DefaultProtocol on Android on the status ping.
func TestNetherNetHTTPPingReportsDefaultClientInfo(t *testing.T) {
	t.Parallel()
	got := make(chan url.Values, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case got <- r.URL.Query():
		default:
		}
		_, _ = w.Write([]byte(`{"name":"world"}`))
	}))
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	go func() { _, _ = (NetherNetHTTP{}).PingContext(ctx, server.Listener.Addr().String()) }()
	select {
	case q := <-got:
		want := map[string]string{
			"version":  DefaultProtocol.Ver(),
			"protocol": strconv.Itoa(int(DefaultProtocol.ID())),
			"platform": strconv.Itoa(int(protocol.DeviceAndroid)),
		}
		for key, value := range want {
			if q.Get(key) != value {
				t.Fatalf("status ping %s = %q, want %q", key, q.Get(key), value)
			}
		}
		if q.Get("id") == "" {
			t.Fatal("status ping carried no id")
		}
	case <-ctx.Done():
		t.Fatal("PingContext sent no status request")
	}
}

// answerStatus writes a server status, as a NetherNet endpoint answers the probe.
func answerStatus(w http.ResponseWriter) { _, _ = w.Write([]byte(`{"name":"server","protocol":2232}`)) }

// A website's 200 page on 443 does not win over a status the game port serves over HTTP later.
func TestProbeNetherNetPassesOverAWebsite(t *testing.T) {
	t.Parallel()
	website := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<!doctype html><html></html>"))
	}))
	t.Cleanup(website.Close)
	signaling := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answerStatus(w) }))
	t.Cleanup(signaling.Close)
	tlsFails := "https://" + signaling.Listener.Addr().String()

	batches := [][]string{{tlsFails, website.URL}, {signaling.URL, "http://" + closedTCPAddress(t)}}
	found, _, status, err := probeNetherNet(t.Context(), probeHTTPClient(website.Client()), batches, time.Minute, 5*time.Second, endpoint.ClientConfig{}.New())
	if err != nil || found != signaling.URL || !status {
		t.Fatalf("probeNetherNet = %q, %v, %v; want the status at %q", found, status, err, signaling.URL)
	}
}

// A 2xx that sets no status, as an endpoint with none set answers, wins once every other URL has failed.
func TestProbeNetherNetFallsBackToAnAnswerWithoutStatus(t *testing.T) {
	t.Parallel()
	empty := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(empty.Close)
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("<html></html>")) }))
	t.Cleanup(page.Close)

	batches := [][]string{{"https://" + closedTCPAddress(t), empty.URL}, {page.URL}}
	found, _, status, err := probeNetherNet(t.Context(), probeHTTPClient(nil), batches, time.Minute, 5*time.Second, endpoint.ClientConfig{}.New())
	if err != nil || found != empty.URL || status {
		t.Fatalf("probeNetherNet = %q, %v, %v; want %q without a status", found, status, err, empty.URL)
	}
}

// A remembered endpoint that served a status and now answers without one no longer counts.
func TestNetherNetHTTPDropsRememberedEndpointThatLostItsStatus(t *testing.T) {
	t.Parallel()
	var website atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if website.Load() {
			_, _ = w.Write([]byte("<html></html>"))
			return
		}
		answerStatus(w)
	}))
	t.Cleanup(server.Close)
	probes := new(ProbeCache)
	network := NetherNetHTTP{Probes: probes}
	address := server.Listener.Addr().String()
	host, port := splitServerAddress(address)
	key := probeKey{host: host, port: port, protocol: int(DefaultProtocol.ID())}
	if selected, err := network.Select(t.Context(), address); err != nil {
		t.Fatalf("first Select = %T, %v; want NetherNet", selected, err)
	}
	website.Store(true)
	if selected, err := network.Select(t.Context(), address); !errors.Is(err, ErrNoNetherNetEndpoint) {
		t.Fatalf("Select after the status went away = %T, %v; want ErrNoNetherNetEndpoint", selected, err)
	}
	if entry := probes.lookup(key); entry != nil {
		t.Fatalf("remembered entry = %+v, want none after endpoint stopped serving status", entry)
	}
}

// A remembered endpoint that served a status and now sets none is probed for afresh and kept as such.
func TestNetherNetHTTPReprobesRememberedEndpointThatSetsNoStatus(t *testing.T) {
	t.Parallel()
	var empty atomic.Bool
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if !empty.Load() {
			answerStatus(w)
		}
	}))
	t.Cleanup(server.Close)
	probes := new(ProbeCache)
	network := NetherNetHTTP{Probes: probes}
	address := server.Listener.Addr().String()
	host, port := splitServerAddress(address)
	if _, err := network.Select(t.Context(), address); err != nil {
		t.Fatal(err)
	}
	empty.Store(true)
	requests.Store(0)
	if selected, err := network.Select(t.Context(), address); err != nil {
		t.Fatalf("Select = %T, %v; want NetherNet", selected, err)
	}
	if n := requests.Load(); n != 2 {
		t.Fatalf("requests = %d, want the remembered URL and then a fresh probe", n)
	}
	if entry := probes.lookup(probeKey{host: host, port: port, protocol: int(DefaultProtocol.ID())}); entry == nil || entry.status {
		t.Fatalf("remembered entry = %+v, want one without a status", entry)
	}
}

// A website's page is no answer, so a domain serving only a website is not mistaken for an endpoint.
func TestProbeNetherNetIgnoresAWebsite(t *testing.T) {
	t.Parallel()
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("<html></html>")) }))
	t.Cleanup(page.Close)
	if found, _, _, err := probeNetherNet(t.Context(), probeHTTPClient(nil), [][]string{{page.URL}}, time.Minute, 5*time.Second, endpoint.ClientConfig{}.New()); err == nil {
		t.Fatalf("probeNetherNet chose the website %q", found)
	}
}

// A remembered endpoint that first answered empty and now serves a status is remembered as serving one.
func TestNetherNetHTTPUpgradesRememberedEndpointThatGainsAStatus(t *testing.T) {
	t.Parallel()
	var serving atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serving.Load() {
			answerStatus(w)
		}
	}))
	t.Cleanup(server.Close)
	probes := new(ProbeCache)
	network := NetherNetHTTP{Probes: probes}
	address := server.Listener.Addr().String()
	host, port := splitServerAddress(address)
	key := probeKey{host: host, port: port, protocol: int(DefaultProtocol.ID())}
	for _, want := range []bool{false, true} {
		serving.Store(want)
		if selected, err := network.Select(t.Context(), address); err != nil {
			t.Fatalf("Select = %T, %v; want NetherNet", selected, err)
		}
		if entry := probes.lookup(key); entry == nil || entry.status != want {
			t.Fatalf("remembered entry = %+v, want status %v", entry, want)
		}
	}
}

// A JSON body that sets no status counts as an answer without one, not as a website.
func TestParseProbeStatusClassifiesBodies(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]error{
		``:                        errNoStatus,
		` `:                       errNoStatus,
		`{}`:                      errNoStatus,
		`null`:                    errNoStatus,
		`{"name":"","players":0}`: errNoStatus,
		`<html></html>`:           errNotStatus,
		`{"name":"server"}`:       nil,
	} {
		if _, err := parseProbeStatus([]byte(body)); !errors.Is(err, want) && !(want == nil && err == nil) {
			t.Fatalf("parseProbeStatus(%q) = %v, want %v", body, err, want)
		}
	}
}

// A status check asks only the endpoint an earlier probe found, as vanilla does on its next join.
func TestNetherNetHTTPStatusAsksTheRememberedEndpoint(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		answerStatus(w)
	}))
	t.Cleanup(server.Close)
	address := closedTCPAddress(t)
	host, port := splitServerAddress(address)
	probes := &ProbeCache{}
	probes.store(probeKey{host: host, port: port, protocol: int(DefaultProtocol.ID())}, server.URL, true)

	status, err := NetherNetHTTP{Probes: probes}.Status(t.Context(), address)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if status.ServerName != "server" || requests.Load() != 1 {
		t.Fatalf("Status = %+v after %d requests, want the remembered endpoint's status after 1", status, requests.Load())
	}
}

// A remembered endpoint that stops answering is forgotten, so the next check finds where the server moved.
func TestNetherNetHTTPStatusForgetsAFailedEndpoint(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answerStatus(w) }))
	t.Cleanup(server.Close)
	address := server.Listener.Addr().String()
	host, port := splitServerAddress(address)
	key := probeKey{host: host, port: port, protocol: int(DefaultProtocol.ID())}
	probes := &ProbeCache{}
	probes.store(key, "http://"+closedTCPAddress(t), true)
	network := NetherNetHTTP{Probes: probes, probeHeadStart: 20 * time.Millisecond}

	if _, err := network.Status(t.Context(), address); !errors.Is(err, ErrNoNetherNetEndpoint) {
		t.Fatalf("first Status = %v, want ErrNoNetherNetEndpoint", err)
	}
	if entry := probes.lookup(key); entry != nil {
		t.Fatalf("failed endpoint still remembered: %#v", entry)
	}
	if status, err := network.Status(t.Context(), address); err != nil || status.ServerName != "server" {
		t.Fatalf("second Status = %+v, %v; want the server's status", status, err)
	}
}

// An endpoint that set no status is not remembered, so a later check finds another that answers with one.
func TestNetherNetHTTPStatusFindsAStatusPastAnEmptyAnswer(t *testing.T) {
	t.Parallel()
	var ready atomic.Bool
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body, code := "", http.StatusOK
		if r.URL.Scheme == "http" {
			if body, code = `{"name":"server","protocol":2232}`, http.StatusOK; !ready.Load() {
				body, code = "", http.StatusServiceUnavailable
			}
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})}
	network := NetherNetHTTP{HTTPClient: client, Probes: &ProbeCache{}, probeHeadStart: 20 * time.Millisecond}
	const address = "status.test:25000"

	if _, err := network.Status(t.Context(), address); !errors.Is(err, errNoStatus) {
		t.Fatalf("first Status = %v, want errNoStatus", err)
	}
	ready.Store(true)
	if status, err := network.Status(t.Context(), address); err != nil || status.ServerName != "server" {
		t.Fatalf("second Status = %+v, %v; want the HTTP endpoint's status", status, err)
	}
}

// A status found past a remembered endpoint without one leaves that endpoint for joins to dial.
func TestNetherNetHTTPStatusKeepsARememberedEmptyAnswer(t *testing.T) {
	t.Parallel()
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := ""
		if r.URL.Scheme == "http" {
			body = `{"name":"server","protocol":2232}`
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})}
	const address = "status.test:25000"
	host, port := splitServerAddress(address)
	key := probeKey{host: host, port: port, protocol: int(DefaultProtocol.ID())}
	probes := &ProbeCache{}
	remembered := probes.store(key, "https://status.test:25000", false)
	network := NetherNetHTTP{HTTPClient: client, Probes: probes, probeHeadStart: 20 * time.Millisecond}

	if status, err := network.Status(t.Context(), address); err != nil || status.ServerName != "server" {
		t.Fatalf("Status = %+v, %v; want the HTTP endpoint's status", status, err)
	}
	if entry := probes.lookup(key); entry != remembered {
		t.Fatalf("probe answer = %#v, want the remembered endpoint %#v", entry, remembered)
	}
}

// When URL is set, Status and PingContext query it directly without probing address or modifying Probes.
func TestNetherNetHTTPStatusAndPingUseConfiguredURL(t *testing.T) {
	t.Parallel()
	configured := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/base/v1/join" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, `{"name":"Configured server","protocol":2225,"version":"1.26.60","level":"world","players":3,"maxPlayers":40,"gameType":0}`)
	}))
	t.Cleanup(configured.Close)

	var otherRequests atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherRequests.Add(1)
		_, _ = io.WriteString(w, `{"name":"Wrong server","protocol":2225,"version":"1.26.60","level":"other","players":99,"maxPlayers":100,"gameType":0}`)
	}))
	t.Cleanup(other.Close)

	probes := &ProbeCache{}
	network := NetherNetHTTP{URL: configured.URL + "/base", Probes: probes}
	for _, address := range []string{"", closedTCPAddress(t), other.Listener.Addr().String()} {
		status, err := network.Status(t.Context(), address)
		if err != nil {
			t.Fatalf("Status(%q): %v", address, err)
		}
		if status.ServerName != "Configured server" || status.PlayerCount != 3 || status.MaxPlayerCount != 40 {
			t.Fatalf("Status(%q) = %+v, want Configured server", address, status)
		}
		pong, err := network.PingContext(t.Context(), address)
		if err != nil {
			t.Fatalf("PingContext(%q): %v", address, err)
		}
		got, err := ParsePongAdvertisement(pong)
		if err != nil {
			t.Fatalf("ParsePongAdvertisement(%q): %v", pong, err)
		}
		if got.MOTD != "Configured server" || got.PlayerCount != 3 || got.MaxPlayerCount != 40 {
			t.Fatalf("PingContext(%q) = %+v, want Configured server", address, got)
		}
	}
	if got := otherRequests.Load(); got != 0 {
		t.Fatalf("address server received %d requests, want 0", got)
	}
	if got := len(probes.entries); got != 0 {
		t.Fatalf("Probes holds %d entries, want 0", got)
	}

	cause := errors.New("endpoint refused")
	failing := NetherNetHTTP{
		URL:        "https://endpoint.example.test/base",
		HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, cause })},
	}
	if _, err := failing.Status(t.Context(), other.Listener.Addr().String()); !errors.Is(err, ErrNoNetherNetEndpoint) || !errors.Is(err, cause) {
		t.Fatalf("failing Status = %v, want ErrNoNetherNetEndpoint wrapping %v", err, cause)
	}
	if _, err := failing.PingContext(t.Context(), other.Listener.Addr().String()); !errors.Is(err, ErrNoNetherNetEndpoint) || !errors.Is(err, cause) {
		t.Fatalf("failing PingContext = %v, want ErrNoNetherNetEndpoint wrapping %v", err, cause)
	}
}
