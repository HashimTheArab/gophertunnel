package minecraft

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/sandertv/gophertunnel/minecraft/auth"
	"github.com/sandertv/gophertunnel/minecraft/protocol/login"
	"github.com/sandertv/gophertunnel/minecraft/protocol/packet"
	"github.com/sandertv/gophertunnel/minecraft/service"
	"golang.org/x/oauth2"
)

// issuerServer serves an OpenID configuration and one signing key, as the authorization service does.
func issuerServer(t *testing.T) *httptest.Server {
	t.Helper()
	return issuerServerWith(t, nil, true)
}

// issuerServerWith is issuerServer that waits for gate, if any, before answering, and serves no keys unless
// withKeys is set.
func issuerServerWith(t *testing.T, gate <-chan struct{}, withKeys bool) *httptest.Server {
	t.Helper()
	server, _ := signingIssuerWith(t, gate, withKeys)
	return server
}

// signingIssuer is issuerServer, returning the key its tokens are signed with.
func signingIssuer(t *testing.T) (*httptest.Server, *rsa.PrivateKey) {
	t.Helper()
	return signingIssuerWith(t, nil, true)
}

// signingIssuerWith is issuerServerWith, returning the key its tokens are signed with.
func signingIssuerWith(t *testing.T, gate <-chan struct{}, withKeys bool) (*httptest.Server, *rsa.PrivateKey) {
	t.Helper()
	key := issuerKey(t)
	var url string
	server := httptest.NewServer(issuerHandler(&url, key, gate, withKeys))
	url = server.URL
	t.Cleanup(server.Close)
	return server, key
}

// issuerKey returns a new key for an issuer to sign tokens with.
func issuerKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// issuerHandler serves the OpenID configuration of the issuer at *url and key as its signing key.
func issuerHandler(url *string, key *rsa.PrivateKey, gate <-chan struct{}, withKeys bool) http.Handler {
	thumbprint := sha1.Sum(key.N.Bytes())
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gate != nil {
			<-gate
		}
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer": *url, "jwks_uri": *url + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/keys":
			set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{}}
			if withKeys {
				set.Keys = append(set.Keys, jose.JSONWebKey{Key: &key.PublicKey, KeyID: "k", Algorithm: "RS256", Use: "sig", CertificateThumbprintSHA1: thumbprint[:]})
			}
			_ = json.NewEncoder(w).Encode(set)
		default:
			http.NotFound(w, r)
		}
	})
}

// signedToken returns a multiplayer token from the issuer at iss, signed with key and bound to cpk.
func signedToken(key *rsa.PrivateKey, iss string, cpk *ecdsa.PublicKey) (string, error) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "k").WithType("JWT"))
	if err != nil {
		return "", err
	}
	now := time.Now()
	return jwt.Signed(signer).Claims(map[string]any{
		"iss": iss + "/", "aud": "api://auth-minecraft-services/multiplayer",
		"iat": now.Unix(), "nbf": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Hour).Unix(),
		"xid": testXUID, "xname": "Steve", "cpk": login.MarshalPublicKey(cpk), "ipt": "PlayFab", "tid": "20CA2",
	}).Serialize()
}

// testXUID is the XUID in the tokens signedToken returns.
const testXUID = "2535400000000000"

// signedTokenSource issues tokens from the issuer at iss, signed with key.
type signedTokenSource struct {
	key *rsa.PrivateKey
	iss string
}

func (signedTokenSource) Token() (*oauth2.Token, error) {
	return &oauth2.Token{AccessToken: "live", Expiry: time.Now().Add(time.Hour)}, nil
}

func (s signedTokenSource) MultiplayerToken(_ context.Context, cpk *ecdsa.PublicKey) (string, error) {
	return signedToken(s.key, s.iss, cpk)
}

// envTokenSource is a signedTokenSource that names the environment it issues tokens from.
type envTokenSource struct {
	signedTokenSource
	env *service.AuthorizationEnvironment
}

func (s envTokenSource) AuthorizationEnvironment() *service.AuthorizationEnvironment { return s.env }

// errDialReached is returned by the network of reachedNetwork, once a dial has verified its token.
var errDialReached = errors.New("dial reached the network")

// reachedNetwork fails every dial with errDialReached.
var reachedNetwork = dialTestNetwork{dial: func(context.Context, string) (net.Conn, error) { return nil, errDialReached }}

// swapIssuer starts authEnv on discovery of from and swaps it to to, leaving from as the replaced issuer.
func swapIssuer(t *testing.T, from, to string) {
	t.Helper()
	current := discoveryWithIssuer(t, from)
	installAuthDiscovery(t, &current)
	if _, err := authEnv(context.Background()); err != nil {
		t.Fatal(err)
	}
	current = discoveryWithIssuer(t, to)
	_, _ = authEnv(context.Background())
	waitPreloadSettled(t)
	if e, _ := authEnv(context.Background()); !sameIssuer(to, e.Issuer) {
		t.Fatalf("environment issuer = %v, want %s", e.Issuer, to)
	}
}

// endGrace stops trusting the issuer the last swap replaced, as a Listener does after its grace.
func endGrace() {
	authState.Lock()
	authState.prevUntil = time.Now()
	authState.Unlock()
}

// A dial verifies its token against the environment its source names, after a Listener stops trusting it.
func TestDialVerifiesAgainstTheSourceEnvironment(t *testing.T) {
	old, key := signingIssuer(t)
	swapIssuer(t, old.URL, issuerServer(t).URL)
	endGrace()
	env := new(service.AuthorizationEnvironment)
	if err := discoveryWithIssuer(t, old.URL).Environment(env); err != nil {
		t.Fatal(err)
	}
	src := envTokenSource{signedTokenSource{key: key, iss: old.URL}, env}
	_, err := (Dialer{TokenSource: src}).DialContextNetwork(context.Background(), reachedNetwork, "example.com:19132")
	if !errors.Is(err, errDialReached) {
		t.Fatalf("dial error = %v, want the token verified", err)
	}
}

// A dial keeps the identity it verified when its issuer's grace ends while it connects.
func TestDialKeepsVerifiedIdentity(t *testing.T) {
	old, key := signingIssuer(t)
	swapIssuer(t, old.URL, issuerServer(t).URL)
	serverKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	listener := &Listener{
		key: serverKey,
		cfg: ListenConfig{
			ErrorLog:               slog.New(slog.DiscardHandler),
			StatusProvider:         NewStatusProvider("Minecraft Server", "Gophertunnel"),
			AuthenticationDisabled: true,
			Compression:            packet.DefaultCompression,
			FlushRate:              -1,
		},
		listener: fakeNetworkListener{addr: &net.UDPAddr{IP: net.IPv4zero, Port: 19132}},
		group:    new(ListenerGroup),
		incoming: make(chan *Conn, 1),
		close:    make(chan struct{}),
	}
	network := dialTestNetwork{dial: func(context.Context, string) (net.Conn, error) {
		endGrace()
		client, server := net.Pipe()
		listener.createConn(pipeConn{Conn: server})
		return pipeConn{Conn: client}, nil
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	src := signedTokenSource{key: key, iss: old.URL}
	conn, err := (Dialer{FlushRate: -1, Handoff: HandoffAfterLogin, TokenSource: src}).DialContextNetwork(ctx, network, "example.com:19132")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if got := conn.IdentityData().XUID; got != testXUID {
		t.Fatalf("identity XUID = %q, want the verified %s", got, testXUID)
	}
}

// A dial waits for a slow issuer as long as its own context allows, beyond a Listener's login bound.
func TestDialVerifiesWithinItsOwnDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const issuer = "https://issuer.test"
		key := issuerKey(t)
		url := issuer
		handler := issuerHandler(&url, key, nil, true)
		client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			time.Sleep(20 * time.Second)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, r)
			return rec.Result(), nil
		})}
		current := discoveryWithIssuer(t, issuer)
		installAuthDiscovery(t, &current)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		src := signedTokenSource{key: key, iss: issuer}
		_, err := (Dialer{HTTPClient: client, TokenSource: src}).DialContextNetwork(ctx, reachedNetwork, "example.com:19132")
		if !errors.Is(err, errDialReached) {
			t.Fatalf("dial error = %v, want the token verified", err)
		}
	})
}

// After a rollback to the replaced issuer, its tokens use the replaced environment's loaded verifier.
func TestIssuingAuthEnvPrefersLoadedRollback(t *testing.T) {
	first := issuerServer(t)
	swapIssuer(t, first.URL, issuerServer(t).URL)
	rollback := new(service.AuthorizationEnvironment)
	if err := discoveryWithIssuer(t, first.URL).Environment(rollback); err != nil {
		t.Fatal(err)
	}
	authState.Lock()
	prev := authState.prev
	authState.want, authState.pending = rollback, true // its preload has not finished
	authState.Unlock()
	t.Cleanup(func() {
		authState.Lock()
		authState.pending = false
		authState.Unlock()
	})
	if e, _ := issuingAuthEnv(tokenFrom(first.URL)); e != prev {
		t.Fatalf("token from the rolled-back issuer matched %p, want the loaded %p", e, prev)
	}
}

// discoveryWithIssuer returns a Discovery whose auth service is issuer.
func discoveryWithIssuer(t *testing.T, issuer string) *service.Discovery {
	t.Helper()
	return discoveryWithService(t, issuer, issuer)
}

// discoveryWithService returns a Discovery whose auth service is at serviceURI, with issuer.
func discoveryWithService(t *testing.T, serviceURI, issuer string) *service.Discovery {
	t.Helper()
	auth, err := json.Marshal(map[string]any{"serviceUri": serviceURI, "issuer": issuer, "playfabTitleId": "20CA2"})
	if err != nil {
		t.Fatal(err)
	}
	return &service.Discovery{ServiceEnvironments: map[string]map[string]json.RawMessage{"auth": {"prod": auth}}, Fetched: time.Now()}
}

// The authorization environment follows discovery, and swaps to a moved issuer only once its verifier is ready.
func TestAuthEnvFollowsDiscovery(t *testing.T) {
	first, moved := issuerServer(t), issuerServer(t)
	current := discoveryWithIssuer(t, first.URL)
	var discoverErr error
	oldDiscover := authEnvDiscover
	authEnvDiscover = func(context.Context) (*service.Discovery, error) { return current, discoverErr }
	resetAuthState()
	t.Cleanup(func() {
		waitPreloadSettled(t)
		authEnvDiscover = oldDiscover
		resetAuthState()
	})
	ctx := context.Background()
	client := &http.Client{}

	initial, err := authEnv(context.WithValue(ctx, oauth2.HTTPClient, client))
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := authEnv(ctx); e != initial {
		t.Fatal("same discovery: environment replaced")
	}
	current = discoveryWithIssuer(t, first.URL)
	if e, _ := authEnv(ctx); e != initial {
		t.Fatal("refreshed discovery with the same issuer: environment replaced")
	}

	current = discoveryWithIssuer(t, moved.URL)
	if e, _ := authEnv(ctx); e != initial {
		t.Fatal("moved issuer: environment replaced before its verifier was ready")
	}
	deadline := time.Now().Add(5 * time.Second)
	var swapped *service.AuthorizationEnvironment
	for time.Now().Before(deadline) {
		if e, _ := authEnv(ctx); e != initial {
			swapped = e
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if swapped == nil || swapped.Issuer.String() != moved.URL {
		t.Fatalf("moved issuer: environment = %v, want issuer %s", swapped, moved.URL)
	}
	if _, err := swapped.VerifierContext(ctx); err != nil {
		t.Fatalf("swapped environment has no verifier: %v", err)
	}
	if swapped.HTTPClient != client {
		t.Fatal("swapped environment lost the first caller's HTTP client")
	}

	discoverErr = errors.New("discovery unavailable")
	if e, err := authEnv(ctx); err != nil || e != swapped {
		t.Fatalf("failed discovery: error = %v, kept environment = %v", err, e == swapped)
	}
}

// Concurrent first calls share one authorization environment.
func TestAuthEnvColdCallsShareOneEnvironment(t *testing.T) {
	server := issuerServer(t)
	d := discoveryWithIssuer(t, server.URL)
	installAuthDiscovery(t, &d)
	envs := make(chan *service.AuthorizationEnvironment, 8)
	for range 8 {
		go func() {
			e, _ := authEnv(context.Background())
			envs <- e
		}()
	}
	first := <-envs
	for range 7 {
		if e := <-envs; e != first || e == nil {
			t.Fatal("concurrent first calls returned different environments")
		}
	}
}

// installAuthDiscovery makes authEnv read *current and starts from an empty state.
func installAuthDiscovery(t *testing.T, current **service.Discovery) {
	t.Helper()
	oldDiscover := authEnvDiscover
	authEnvDiscover = func(context.Context) (*service.Discovery, error) { return *current, nil }
	resetAuthState()
	t.Cleanup(func() {
		waitPreloadSettled(t)
		authEnvDiscover = oldDiscover
		resetAuthState()
	})
}

// waitPreloadSettled waits until no changed environment is loading.
func waitPreloadSettled(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		authState.Lock()
		pending := authState.pending
		authState.Unlock()
		if !pending {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("preload did not finish")
}

// A preload superseded by a newer discovery is discarded instead of installed.
func TestAuthEnvDiscardsSupersededPreload(t *testing.T) {
	gate := make(chan struct{})
	first, moved := issuerServer(t), issuerServerWith(t, gate, true)
	current := discoveryWithIssuer(t, first.URL)
	installAuthDiscovery(t, &current)
	initial, err := authEnv(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	current = discoveryWithIssuer(t, moved.URL)
	_, _ = authEnv(context.Background())
	current = discoveryWithIssuer(t, first.URL)
	_, _ = authEnv(context.Background())
	close(gate)
	waitPreloadSettled(t)
	if e, _ := authEnv(context.Background()); e != initial {
		t.Fatalf("environment issuer = %v, want the restored %s", e.Issuer, first.URL)
	}
}

// An issuer that serves no signing keys does not replace the working environment.
func TestAuthEnvKeepsEnvironmentWithoutSigningKeys(t *testing.T) {
	gate := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(gate) }) }
	first, keyless := issuerServer(t), issuerServerWith(t, gate, false)
	t.Cleanup(release)
	current := discoveryWithIssuer(t, first.URL)
	installAuthDiscovery(t, &current)
	initial, err := authEnv(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	current = discoveryWithIssuer(t, keyless.URL)
	_, _ = authEnv(context.Background())
	authState.Lock()
	firstTry := authState.want // read while the preload waits on the issuer
	authState.Unlock()
	release()
	waitPreloadSettled(t)
	authState.Lock()
	retry := authState.want
	authState.Unlock()
	if retry == nil || retry == firstTry {
		t.Fatal("failed preload is not retried with a fresh environment")
	}
	if e, _ := authEnv(context.Background()); e != initial {
		t.Fatalf("environment issuer = %v, want the working %s", e.Issuer, first.URL)
	}
	authState.Lock()
	backingOff := time.Now().Before(authState.retryAt)
	authState.Unlock()
	if !backingOff {
		t.Fatal("failed preload is not backing off")
	}
}

// An older Discovery read before a refresh does not roll back a change a newer one started.
func TestAuthEnvIgnoresOlderDiscovery(t *testing.T) {
	gate := make(chan struct{})
	first, moved := issuerServer(t), issuerServerWith(t, gate, true)
	older := discoveryWithIssuer(t, first.URL)
	current := older
	installAuthDiscovery(t, &current)
	t.Cleanup(func() { close(gate) })
	if _, err := authEnv(context.Background()); err != nil {
		t.Fatal(err)
	}
	current = discoveryWithIssuer(t, moved.URL)
	_, _ = authEnv(context.Background())
	stale := discoveryWithIssuer(t, first.URL)
	stale.Fetched = older.Fetched
	current = stale
	_, _ = authEnv(context.Background())
	authState.Lock()
	want := authState.want
	authState.Unlock()
	if want == nil || want.Issuer.String() != moved.URL {
		t.Fatalf("pending environment = %v, want the newer issuer %s", want, moved.URL)
	}
}

// tokenFrom returns an unsigned RS256 token whose iss claim is iss; issuingAuthEnv reads it without verifying.
func tokenFrom(iss string) string {
	return tokenWithAlgorithm("RS256", iss)
}

// tokenWithAlgorithm returns an unsigned token with the alg header alg and the iss claim iss.
func tokenWithAlgorithm(alg, iss string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"`+alg+`"}`)) + "." + enc([]byte(`{"iss":"`+iss+`"}`)) + "." + enc([]byte("sig"))
}

// The issuer is read whichever asymmetric algorithm signed the token.
func TestTokenIssuerReadsAllAlgorithms(t *testing.T) {
	for _, alg := range tokenAlgorithms {
		if got := tokenIssuer(tokenWithAlgorithm(string(alg), "https://issuer.example")); got != "https://issuer.example" {
			t.Errorf("tokenIssuer(%s token) = %q", alg, got)
		}
	}
}

// A token is matched to the environment of its issuer: current, being loaded, or replaced by the last swap.
func TestIssuingAuthEnvFollowsTheTokenIssuer(t *testing.T) {
	gate := make(chan struct{})
	first, moved, loading := issuerServer(t), issuerServer(t), issuerServerWith(t, gate, true)
	current := discoveryWithIssuer(t, first.URL)
	installAuthDiscovery(t, &current)
	t.Cleanup(func() { close(gate) })
	if _, err := authEnv(context.Background()); err != nil {
		t.Fatal(err)
	}
	current = discoveryWithIssuer(t, moved.URL)
	_, _ = authEnv(context.Background())
	waitPreloadSettled(t)
	current = discoveryWithIssuer(t, loading.URL)
	_, _ = authEnv(context.Background())

	for _, iss := range []string{first.URL, moved.URL + "/", loading.URL} {
		e, ok := issuingAuthEnv(tokenFrom(iss))
		if !ok || !sameIssuer(iss, e.Issuer) {
			t.Errorf("token from %s matched environment %v", iss, e.Issuer)
		}
	}
	if e, _ := issuingAuthEnv(tokenFrom("https://untrusted.example")); e.Issuer.String() != moved.URL {
		t.Errorf("token from an untrusted issuer matched %v, want the current %s", e.Issuer, moved.URL)
	}
	authState.Lock()
	authState.prevUntil = time.Now()
	authState.Unlock()
	if e, _ := issuingAuthEnv(tokenFrom(first.URL)); e.Issuer.String() != moved.URL {
		t.Errorf("token from the replaced issuer after its grace matched %v, want the current %s", e.Issuer, moved.URL)
	}
}

// Verifying a login, which passes a bare context, refreshes discovery with the Listener's HTTP client.
func TestAuthVerifierUsesItsHTTPClient(t *testing.T) {
	server := issuerServer(t)
	d := discoveryWithIssuer(t, server.URL)
	client := &http.Client{}
	var used *http.Client
	oldDiscover := authEnvDiscover
	authEnvDiscover = func(ctx context.Context) (*service.Discovery, error) {
		used = auth.ContextClient(ctx)
		return d, nil
	}
	resetAuthState()
	t.Cleanup(func() {
		waitPreloadSettled(t)
		authEnvDiscover = oldDiscover
		resetAuthState()
	})
	_, _ = authVerifier{client: client}.Verify(context.Background(), tokenFrom(server.URL))
	if used != client {
		t.Fatal("discovery did not use the verifier's HTTP client")
	}
}

// A swap that keeps the issuer, such as a moved service URI, keeps trusting the issuer replaced before it.
func TestConfigurationSwapKeepsPreviousIssuer(t *testing.T) {
	first, moved := issuerServer(t), issuerServer(t)
	current := discoveryWithIssuer(t, first.URL)
	installAuthDiscovery(t, &current)
	for _, d := range []*service.Discovery{
		discoveryWithIssuer(t, first.URL),
		discoveryWithIssuer(t, moved.URL),
		discoveryWithService(t, moved.URL+"/v2", moved.URL),
	} {
		current = d
		_, _ = authEnv(context.Background())
		waitPreloadSettled(t)
	}
	e, _ := authEnv(context.Background())
	if e.ServiceURI.String() != moved.URL+"/v2" {
		t.Fatalf("environment service = %v, want the moved %s/v2", e.ServiceURI, moved.URL)
	}
	if prev, _ := issuingAuthEnv(tokenFrom(first.URL)); !sameIssuer(first.URL, prev.Issuer) {
		t.Fatalf("token from the first issuer matched %v after a configuration swap", prev.Issuer)
	}
}

// resetAuthState empties the authorization environment authEnv maintains.
func resetAuthState() {
	authState.Lock()
	defer authState.Unlock()
	authState.env, authState.prev, authState.seen, authState.want = nil, nil, nil, nil
	authState.pending, authState.retryAt, authState.prevUntil = false, time.Time{}, time.Time{}
}
