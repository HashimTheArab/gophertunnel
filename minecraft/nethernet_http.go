package minecraft

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/df-mc/go-nethernet/endpoint"
	"github.com/sandertv/gophertunnel/minecraft/protocol"
)

// netherNetProbeTimeout bounds the whole probe.
const netherNetProbeTimeout = 6 * time.Second

// HTTPProbeHeadStart is how long the HTTPS batch runs alone at most before HTTP is asked too, as
// in vanilla. HTTP starts sooner once every HTTPS request has failed.
const HTTPProbeHeadStart = 3 * time.Second

// defaultServerPort is the game port probed, besides the scheme's own, when a server address names
// no port.
const defaultServerPort = 19132

// transportSelector is a Network that resolves its endpoint per address.
type transportSelector interface {
	Select(ctx context.Context, address string) (Network, error)
}

// TransportError is a failed Dialer dial on a network that resolves its transport per address, such
// as NetherNetHTTP. A net.Error cause, such as a timeout, is found through Unwrap with errors.As.
type TransportError struct {
	Network Network
	Err     error
}

// Error returns Err's message unchanged.
func (e *TransportError) Error() string { return e.Err.Error() }

// Unwrap ...
func (e *TransportError) Unwrap() error { return e.Err }

// defaultProbeClientInfo is the info a probe reports when no dial supplies it.
func defaultProbeClientInfo() endpoint.ClientInfo {
	return endpoint.ClientInfo{Version: DefaultProtocol.Ver(), Protocol: int(DefaultProtocol.ID()), Platform: int(protocol.DeviceAndroid)}
}

// fillClientInfo returns info with each unset field taken from fallback.
func fillClientInfo(info, fallback endpoint.ClientInfo) endpoint.ClientInfo {
	return endpoint.ClientInfo{Version: cmp.Or(info.Version, fallback.Version), Protocol: cmp.Or(info.Protocol, fallback.Protocol), Platform: cmp.Or(info.Platform, fallback.Platform)}
}

type probeMode uint8

const (
	probeHTTPOnly probeMode = iota
	probeStatus
)

// probeCacheTTL bounds how long a probe answer is reused, so a server that changes endpoint
// without failing dials on the old one is picked up again.
const probeCacheTTL = 10 * time.Minute

// ProbeCache holds probe answers per host, port and reported protocol for ten
// minutes, or until a dial through one fails. The zero value is ready to use.
type ProbeCache struct {
	mu      sync.Mutex
	entries map[probeKey]*probeEntry
}

type probeKey struct {
	host     string
	port     uint16
	protocol int // the protocol the probe reported
}

// probeEntry is one probe answer: a NetherNet HTTP endpoint URL.
type probeEntry struct {
	endpoint string
	status   bool // the endpoint answered with a status, not only some 2xx
	expires  time.Time
}

// lookup returns an unexpired probe answer, or nil.
func (c *ProbeCache) lookup(key probeKey) *probeEntry {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entry := c.entries[key]
	if entry == nil || !time.Now().Before(entry.expires) {
		return nil
	}
	return entry
}

// store returns this probe's answer, keeping any answer another probe stored since lookup.
func (c *ProbeCache) store(key probeKey, endpoint string, status bool) *probeEntry {
	now := time.Now()
	entry := &probeEntry{endpoint: endpoint, status: status, expires: now.Add(probeCacheTTL)}
	if c == nil {
		return entry
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[probeKey]*probeEntry)
	}
	for k, stored := range c.entries {
		if !now.Before(stored.expires) {
			delete(c.entries, k)
		}
	}
	if c.entries[key] == nil {
		c.entries[key] = entry
	}
	return entry
}

// probeChoice is the probe answer a Network was built from.
type probeChoice struct {
	cache *ProbeCache
	key   probeKey
	entry *probeEntry
}

// rememberedChoice returns the answer cache remembers for host and port probed with info, with a
// nil entry when it has none. Vanilla keys its probe cache by the lower-cased host and the port
// exactly as given; the protocol is part of the key because a server may refuse outdated ones.
func rememberedChoice(cache *ProbeCache, host string, port uint16, info endpoint.ClientInfo) probeChoice {
	choice := probeChoice{cache: cache, key: probeKey{host: strings.ToLower(host), port: port, protocol: info.Protocol}}
	choice.entry = cache.lookup(choice.key)
	return choice
}

// forgetAfter drops the answer after any failed dial, so the next Select probes again. An answer
// stored since by another Select is kept.
func (p probeChoice) forgetAfter(err error) {
	if err != nil {
		p.replace(nil)
	}
}

// replace returns p holding next, which is stored in place of p's answer, or dropping it when next
// is nil, unless another Select has stored a newer answer since.
func (p probeChoice) replace(next *probeEntry) probeChoice {
	if p.cache != nil {
		p.cache.mu.Lock()
		if p.cache.entries[p.key] == p.entry {
			if next == nil {
				delete(p.cache.entries, p.key)
			} else {
				p.cache.entries[p.key] = next
			}
		}
		p.cache.mu.Unlock()
	}
	p.entry = next
	return p
}

// ErrNoNetherNetEndpoint is the failure of a probe that found no NetherNet HTTP signaling endpoint
// for a server. A probe ended by the caller's context fails with the context's error instead.
var ErrNoNetherNetEndpoint = errors.New("minecraft: no NetherNet HTTP signaling endpoint answered")

// endpointStatus reads the status the endpoint at base answered its probe with.
func endpointStatus(base string, body []byte) (endpoint.Status, error) {
	status, err := parseProbeStatus(body)
	if err != nil {
		return status, fmt.Errorf("%s: read status: %w", base, err)
	}
	return status, nil
}

// parseProbeStatus reads the server status a NetherNet endpoint answers the probe with. An empty body
// or one decoding to no status, such as {} or null, is errNoStatus; any other is errNotStatus.
func parseProbeStatus(body []byte) (endpoint.Status, error) {
	if len(bytes.TrimSpace(body)) == 0 {
		return endpoint.Status{}, errNoStatus
	}
	var status endpoint.Status
	if err := json.Unmarshal(body, &status); err != nil {
		return endpoint.Status{}, fmt.Errorf("%w: %w", errNotStatus, err)
	}
	if status == (endpoint.Status{}) {
		return endpoint.Status{}, errNoStatus
	}
	return status, nil
}

var (
	// errNoStatus is an endpoint's answer that sets no status, as go-nethernet's handler answers
	// before one is set.
	errNoStatus = errors.New("no status")
	// errNotStatus is an answer that is not a status at all, such as a website's page.
	errNotStatus = errors.New("not a NetherNet status")
)

// ProbeNetherNet returns the base URL of the NetherNet HTTP signaling endpoint that answers
// GET {url}/v1/join within six seconds, as probeNetherNet picks it, asking HTTPS before HTTP and, for
// port zero or 19132, port 19132 and the schemes' default ports. The GET carries no client info.
func ProbeNetherNet(ctx context.Context, client *http.Client, host string, port uint16) (string, error) {
	found, _, _, err := probeNetherNet(ctx, probeHTTPClient(client), probeBatches(host, port), HTTPProbeHeadStart, netherNetProbeTimeout, endpoint.ClientConfig{}.New())
	return found, err
}

// probeNetherNet returns the winning endpoint, the start of its body and whether that is a status. A
// status wins at once, a 2xx with errNoStatus only once nothing better can answer, and errNotStatus
// is no answer.
func probeNetherNet(ctx context.Context, client *http.Client, batches [][]string, headStart, timeout time.Duration, probe *endpoint.Client) (string, []byte, bool, error) {
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	total := 0
	for _, endpoints := range batches {
		total += len(endpoints)
	}
	results := make(chan probeResult, total)
	var before *probeBatch
	order := 0
	for i, endpoints := range batches {
		batch, previous := newProbeBatch(len(endpoints)), before
		startBy := time.Now().Add(time.Duration(i) * headStart)
		for _, endpoint := range endpoints {
			r := probeResult{order: order, endpoint: endpoint}
			order++
			go func() {
				if previous != nil {
					previous.wait(ctx, startBy)
				}
				if r.err = ctx.Err(); r.err != nil {
					r.err = fmt.Errorf("%s: %w", endpoint, r.err)
				} else if r.body, r.err = probeEndpoint(ctx, client, endpoint, probe); r.err == nil {
					_, err := parseProbeStatus(r.body)
					r.status = err == nil
					if errors.Is(err, errNotStatus) {
						r.err = fmt.Errorf("%s: %w", endpoint, err)
					}
				}
				results <- r
				if r.err != nil || !r.status {
					batch.fail()
				}
			}()
		}
		before = batch
	}
	var errs []error
	var other *probeResult // the earliest 2xx in URL order that sets no status
	for range total {
		r := <-results
		switch {
		case r.err != nil:
			errs = append(errs, r.err)
		case r.status:
			return r.endpoint, r.body, true, nil
		case other == nil || r.order < other.order:
			other = &r
		}
	}
	if other != nil && parent.Err() == nil {
		return other.endpoint, other.body, false, nil
	}
	if err := parent.Err(); err != nil {
		errs = append(errs, err)
	}
	return "", nil, false, fmt.Errorf("probe NetherNet: %w", errors.Join(errs...))
}

// probeResult is one endpoint's answer, by its place in URL order; err is nil for a 2xx whose body is
// a server status, reported by status, or sets none.
type probeResult struct {
	order    int
	endpoint string
	body     []byte
	status   bool
	err      error
}

// probeBatch tells the batch after it when to start. A status ends the whole probe, so only failures,
// which here include a 2xx that sets no status, release the next batch.
type probeBatch struct {
	pending atomic.Int32
	failed  chan struct{} // closed once every request has failed
}

func newProbeBatch(size int) *probeBatch {
	b := &probeBatch{failed: make(chan struct{})}
	b.pending.Store(int32(size))
	return b
}

// fail records one failed request, after its result was sent.
func (b *probeBatch) fail() {
	if b.pending.Add(-1) == 0 {
		close(b.failed)
	}
}

// wait blocks until the next batch may start: once every request here has failed, or at startBy.
func (b *probeBatch) wait(ctx context.Context, startBy time.Time) {
	select {
	case <-b.failed:
	case <-time.After(time.Until(startBy)):
	case <-ctx.Done():
	}
}

// probeBatches lists base URLs in vanilla's order: the HTTPS batch, then the HTTP batch, each with
// the game port first. An address with no port or port 19132 also asks the scheme's own port.
// Unlike vanilla, IPv6 literals are bracketed, so such a host can answer.
func probeBatches(host string, port uint16) [][]string {
	if port != 0 && port != defaultServerPort {
		return [][]string{{probeURL("https", host, port)}, {probeURL("http", host, port)}}
	}
	return [][]string{
		{probeURL("https", host, defaultServerPort), probeURL("https", host, 0)},
		{probeURL("http", host, defaultServerPort), probeURL("http", host, 0)},
	}
}

// probeURL returns scheme://host:port, or scheme://host for port zero, bracketing an IPv6 literal
// whether or not host came bracketed.
func probeURL(scheme, host string, port uint16) string {
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != 0 {
		host += ":" + strconv.Itoa(int(port))
	}
	return scheme + "://" + host
}

// maxProbeStatusSize is how much of a probe answer's body is kept as the server's status.
const maxProbeStatusSize = 64 << 10

// probeEndpoint asks endpoint for GET /v1/join and returns up to maxProbeStatusSize bytes of the
// body of a 2xx answer, which holds the server's status.
func probeEndpoint(ctx context.Context, client *http.Client, base string, probe *endpoint.Client) ([]byte, error) {
	request, err := probe.ProbeRequest(ctx, base)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	// The answer counts only once its whole body has arrived; the probe deadline bounds the read,
	// so a stalled or endless body loses to the timeout.
	body, err := io.ReadAll(io.LimitReader(response.Body, maxProbeStatusSize))
	if err == nil {
		_, err = io.Copy(io.Discard, response.Body)
	}
	_ = response.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("%s: read body: %w", base, err)
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return nil, fmt.Errorf("%s: status %d", base, response.StatusCode)
	}
	return body, nil
}

// probeHTTPClient copies client with redirects disabled, so a 3xx counts as no answer.
func probeHTTPClient(client *http.Client) *http.Client {
	copied := http.Client{}
	if client != nil {
		copied = *client
	}
	copied.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &copied
}

// splitServerAddress splits host:port, unbracketing an IPv6 host; an address without a valid port
// gets port zero.
func splitServerAddress(address string) (string, uint16) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return strings.TrimSuffix(strings.TrimPrefix(address, "["), "]"), 0
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return host, 0
	}
	return host, uint16(port)
}

// NetherNetHTTP is a Network that dials NetherNet through a server's HTTP signaling endpoint.
// When URL is empty, the endpoint is the one ProbeNetherNet finds for the dial address, and a
// server without one fails with ErrNoNetherNetEndpoint.
type NetherNetHTTP struct {
	// URL is the endpoint's base URL, such as https://play.example.com:19132. When set, nothing is
	// probed, and the dial address only gives the login its port when URL has none.
	URL string
	// NetherNet configures the dial; its Signaling and DialSignaling are replaced by the endpoint's.
	NetherNet NetherNet
	// HTTPClient sends the probe and signaling requests; nil uses http.DefaultTransport. Redirects
	// are never followed.
	HTTPClient *http.Client
	// Probes remembers working URLs and rechecks them on every join. Share only within one network policy.
	Probes *ProbeCache
	// ServerTrust, when set, decides whether to join once the server has proved its identity;
	// servers without an identity are then refused. A decision slow enough for the server to drop
	// the idle connection is followed by one silent redial.
	ServerTrust ServerTrust
	// ProbeClientInfo is reported on the probe, as the vanilla client reports its own, by joins and
	// status queries alike. A Dialer fills its unset fields from the dial; any still unset report
	// DefaultProtocol on Android.
	ProbeClientInfo endpoint.ClientInfo

	probeHeadStart   time.Duration    // overrides HTTPProbeHeadStart in tests
	probeTimeout     time.Duration    // overrides netherNetProbeTimeout in tests
	trustRedialAfter time.Duration    // overrides trustRedialAfter in tests
	choice           probeChoice      // the cached probe answer to drop when a dial fails
	probeClient      *endpoint.Client // the probe's client, reused for the offer so both carry one network ID
}

// probeClientInfo returns ProbeClientInfo with each unset field reporting DefaultProtocol on Android,
// so the probe never carries the partial info servers refuse.
func (n NetherNetHTTP) probeClientInfo() endpoint.ClientInfo {
	return fillClientInfo(n.ProbeClientInfo, defaultProbeClientInfo())
}

// withProbeClientInfo returns n reporting info in the unset fields of ProbeClientInfo.
func (n NetherNetHTTP) withProbeClientInfo(info endpoint.ClientInfo) transportSelector {
	n.ProbeClientInfo = fillClientInfo(n.ProbeClientInfo, info)
	return n
}

// probe runs probeNetherNet with the package timings unless a test overrides them.
func (n NetherNetHTTP) probe(ctx context.Context, client *http.Client, batches [][]string, probeClient *endpoint.Client) (string, []byte, bool, error) {
	return probeNetherNet(ctx, client, batches, cmp.Or(n.probeHeadStart, HTTPProbeHeadStart), cmp.Or(n.probeTimeout, netherNetProbeTimeout), probeClient)
}

// resolveProbe rechecks a remembered URL with the client whose network ID the offer must reuse.
func (n NetherNetHTTP) resolveProbe(ctx context.Context, address string, mode probeMode) (choice probeChoice, body []byte, probeClient *endpoint.Client, err error) {
	info := n.probeClientInfo()
	host, port := splitServerAddress(address)
	choice = rememberedChoice(n.Probes, host, port, info)
	if mode == probeStatus && choice.entry != nil && !choice.entry.status {
		// Probe past an endpoint without status without disturbing the dial that stored it.
		choice.cache, choice.entry = nil, nil
	}
	batches := probeBatches(host, port)
	if choice.entry != nil {
		batches = [][]string{{choice.entry.endpoint}}
	}
	client := probeHTTPClient(n.HTTPClient)
	probeClient = endpoint.ClientConfig{HTTPClient: client, Logger: n.NetherNet.Log, ClientInfo: info}.New()
	found, body, status, err := n.probe(ctx, client, batches, probeClient)
	switch {
	case choice.entry == nil:
	case err == nil && status && !choice.entry.status:
		choice = choice.replace(&probeEntry{endpoint: found, status: true, expires: choice.entry.expires})
	case errors.Is(err, errNotStatus) || err == nil && !status && choice.entry.status:
		// The remembered endpoint answers with less than it did, such as a website's page.
		choice = choice.replace(nil)
		found, body, status, err = n.probe(ctx, client, probeBatches(host, port), probeClient)
	}
	if err != nil {
		if ctx.Err() != nil {
			return choice, nil, nil, ctx.Err()
		}
		return choice.replace(nil), nil, nil, fmt.Errorf("%w at %s: %w", ErrNoNetherNetEndpoint, address, err)
	}
	if choice.entry == nil {
		if mode == probeStatus && !status {
			// An endpoint without a status would hide one with it.
			choice.cache = nil
		}
		choice.entry = choice.cache.store(choice.key, found, status)
	}
	return choice, body, probeClient, nil
}

// Select returns n with its endpoint resolved: URL when set, otherwise the endpoint a probe of
// address finds, as ProbeNetherNet would but reporting the client. It fails when nothing answers.
func (n NetherNetHTTP) Select(ctx context.Context, address string) (Network, error) {
	return n.resolve(ctx, address)
}

// fixedTransport names n as the transport of a Dialer dial whose Select found no endpoint.
func (n NetherNetHTTP) fixedTransport() Network { return n }

// resolve returns n with URL set, probing address for it when it is empty.
func (n NetherNetHTTP) resolve(ctx context.Context, address string) (NetherNetHTTP, error) {
	if n.URL != "" {
		return n, nil
	}
	choice, _, client, err := n.resolveProbe(ctx, address, probeHTTPOnly)
	if err != nil {
		return n, err
	}
	n.URL, n.choice, n.probeClient = choice.entry.endpoint, choice, client
	return n, nil
}

// loginAddress returns the server address a vanilla client puts in its login after joining this
// endpoint for address: the URL followed by its port, or for a URL without one the URL with the
// port address names, 19132 when it names none. A probed URL with a port always has the dialed one.
func (n NetherNetHTTP) loginAddress(address string) string {
	u, err := url.Parse(n.URL)
	if err != nil {
		return n.URL
	}
	if p := u.Port(); p != "" {
		return n.URL + ":" + p
	}
	_, port := splitServerAddress(address)
	if port == 0 {
		port = defaultServerPort
	}
	u.Host = net.JoinHostPort(u.Hostname(), strconv.Itoa(int(port)))
	return u.String()
}

// Status returns the status of the NetherNet HTTP signaling endpoint. When URL is set, that
// endpoint is queried directly without probing address or modifying Probes; otherwise address is
// probed, probing past a remembered endpoint that set no status without disturbing it, remembering
// only an endpoint that answered with a status, and forgetting a remembered endpoint that fails.
func (n NetherNetHTTP) Status(ctx context.Context, address string) (endpoint.Status, error) {
	if n.URL != "" {
		client := probeHTTPClient(n.HTTPClient)
		probeClient := endpoint.ClientConfig{HTTPClient: client, Logger: n.NetherNet.Log, ClientInfo: n.probeClientInfo()}.New()
		found, body, _, err := n.probe(ctx, client, [][]string{{n.URL}}, probeClient)
		if err != nil {
			if ctx.Err() != nil {
				return endpoint.Status{}, ctx.Err()
			}
			return endpoint.Status{}, fmt.Errorf("%w at %s: %w", ErrNoNetherNetEndpoint, n.URL, err)
		}
		return endpointStatus(found, body)
	}
	choice, body, _, err := n.resolveProbe(ctx, address, probeStatus)
	if err != nil {
		return endpoint.Status{}, err
	}
	return endpointStatus(choice.entry.endpoint, body)
}

// trustRedialAfter is how long a trust decision may keep a fresh connection idle before it is
// replaced with a new one: servers drop a connection left idle for about ten seconds.
const trustRedialAfter = 5 * time.Second

// transport returns NetherNet signaling through the endpoint, with the probe's network ID when
// probed and a fresh one otherwise.
func (n NetherNetHTTP) transport() NetherNet {
	transport := n.NetherNet
	transport.Signaling = nil
	signaling := n.probeClient
	if signaling == nil {
		signaling = endpoint.ClientConfig{HTTPClient: probeHTTPClient(n.HTTPClient), Logger: n.NetherNet.Log}.New()
	}
	transport.DialSignaling = func(context.Context, string) (SignalingConn, error) {
		return endpointSignaling{signaling}, nil
	}
	if n.ServerTrust != nil {
		transport.Dialer.AllowIdentitylessServer = false
	}
	return transport
}

func (n NetherNetHTTP) redialAfter() time.Duration {
	if n.trustRedialAfter > 0 {
		return n.trustRedialAfter
	}
	return trustRedialAfter
}

// dial resolves the endpoint, runs a NetherNet dial to it and asks ServerTrust about the key the
// server proved it holds. A decision slow enough that the server may have dropped the idle
// connection is followed by a redial, which does not ask again about keys already trusted.
func (n NetherNetHTTP) dial(ctx context.Context, address string, dial func(t NetherNet, endpoint string) (net.Conn, error)) (conn net.Conn, err error) {
	defer func() {
		n.choice.forgetAfter(err)
	}()
	if n, err = n.resolve(ctx, address); err != nil {
		return nil, err
	}
	target := explicitPort(n.URL)
	var trusted []*ecdsa.PublicKey
	for {
		conn, err := dial(n.transport(), target)
		if err != nil || n.ServerTrust == nil {
			return conn, err
		}
		holder, ok := conn.(interface{ PublicKey() *ecdsa.PublicKey })
		key := (*ecdsa.PublicKey)(nil)
		if ok {
			key = holder.PublicKey()
		}
		if key == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("%w: server presented no verified identity", ErrServerNotTrusted)
		}
		if slices.ContainsFunc(trusted, func(known *ecdsa.PublicKey) bool { return known.Equal(key) }) {
			return conn, nil
		}
		start := time.Now()
		ok, err = n.ServerTrust.TrustServer(ctx, n.URL, key)
		if err != nil || !ok {
			_ = conn.Close()
			if err != nil {
				return nil, fmt.Errorf("%w: %w", ErrServerNotTrusted, err)
			}
			return nil, ErrServerNotTrusted
		}
		if err := ctx.Err(); err != nil {
			_ = conn.Close()
			return nil, err
		}
		if time.Since(start) <= n.redialAfter() {
			return conn, nil
		}
		trusted = append(trusted, key)
		_ = conn.Close()
	}
}

// DialContext dials the endpoint; address is used only to find one when URL is empty.
func (n NetherNetHTTP) DialContext(ctx context.Context, address string) (net.Conn, error) {
	return n.dial(ctx, address, func(t NetherNet, endpoint string) (net.Conn, error) { return t.DialContext(ctx, endpoint) })
}

// DialContextIdentity ...
func (n NetherNetHTTP) DialContextIdentity(ctx context.Context, address, token string, key *ecdsa.PrivateKey) (net.Conn, error) {
	return n.dial(ctx, address, func(t NetherNet, endpoint string) (net.Conn, error) {
		return t.DialContextIdentity(ctx, endpoint, token, key)
	})
}

// DialContextIdentityProvider ...
func (n NetherNetHTTP) DialContextIdentityProvider(ctx context.Context, address, token string, key *ecdsa.PrivateKey, identityProvider string) (net.Conn, error) {
	return n.dial(ctx, address, func(t NetherNet, endpoint string) (net.Conn, error) {
		return t.DialContextIdentityProvider(ctx, endpoint, token, key, identityProvider)
	})
}

// PingContext returns the server's NetherNet HTTP status formatted as Bedrock pong bytes.
func (n NetherNetHTTP) PingContext(ctx context.Context, address string) ([]byte, error) {
	status, err := n.Status(ctx, address)
	if err != nil {
		return nil, err
	}
	return status.RakNet(), nil
}

// Listen ...
func (NetherNetHTTP) Listen(string) (NetworkListener, error) {
	return nil, errors.New("minecraft: NetherNet HTTP signaling: listen not supported")
}

// endpointSignaling wraps the endpoint.Client a dial signals through; the client holds no connection
// to close.
type endpointSignaling struct{ *endpoint.Client }

// Close ...
func (endpointSignaling) Close() error { return nil }

// explicitPort adds the scheme's default port to a probed URL that names none.
func explicitPort(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Port() != "" {
		return rawURL
	}
	port := "443"
	if u.Scheme == "http" {
		port = "80"
	}
	u.Host = net.JoinHostPort(u.Hostname(), port)
	return u.String()
}
