package realms

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/df-mc/go-xsapi/v2/xal/xasu"
	"github.com/df-mc/go-xsapi/v2/xal/xsts"
	"github.com/sandertv/gophertunnel/minecraft/auth"
	"github.com/sandertv/gophertunnel/minecraft/service"
	"golang.org/x/oauth2"
)

func TestRealmAddressRequestsImmediately(t *testing.T) {
	type recordedRequest struct {
		method string
		path   string
		body   []byte
	}
	requests := make(chan recordedRequest, 1)
	c := &Client{
		requestFunc: func(_ context.Context, method, path string, body []byte) ([]byte, int, error) {
			requests <- recordedRequest{method: method, path: path, body: body}
			return []byte(`{"address":"127.0.0.1:19132","networkProtocol":"DEFAULT"}`), http.StatusOK, nil
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	addr, err := c.RealmAddress(ctx, 42)
	if err != nil {
		t.Fatalf("RealmAddress: %v", err)
	}
	if addr.Address != "127.0.0.1:19132" || addr.NetworkProtocol != NetworkProtocolDefault {
		t.Fatalf("RealmAddress = %+v", addr)
	}
	select {
	case got := <-requests:
		if got.method != http.MethodPost || got.path != "/worlds/42/join" {
			t.Fatalf("request = %s %s", got.method, got.path)
		}
		var body struct {
			JoinIntention string            `json:"joinIntention"`
			PingRegions   []json.RawMessage `json:"pingRegions"`
		}
		if err := json.Unmarshal(got.body, &body); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		if body.JoinIntention != "VANILLA" || body.PingRegions == nil || len(body.PingRegions) != 0 {
			t.Fatalf("request body = %+v", body)
		}
	default:
		t.Fatal("RealmAddress did not request before waiting for a retry delay")
	}
}

func TestRealmAddressDoesNotRetryServiceUnavailableWithoutRetryAfter(t *testing.T) {
	attempts := 0
	wantErr := errors.New("starting")
	c := &Client{
		requestFunc: func(_ context.Context, _, _ string, _ []byte) ([]byte, int, error) {
			attempts++
			return nil, http.StatusServiceUnavailable, wantErr
		},
	}

	if _, err := c.RealmAddress(context.Background(), 42); !errors.Is(err, wantErr) {
		t.Fatalf("RealmAddress error = %v, want %v", err, wantErr)
	}
	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1", attempts)
	}
}

func TestClientStorySettings(t *testing.T) {
	c := &Client{
		requestFunc: func(_ context.Context, method, path string, _ []byte) ([]byte, int, error) {
			if method != http.MethodGet || path != "/worlds/42/stories/settings" {
				t.Fatalf("request = %s %s", method, path)
			}
			return []byte(`{"autostories":true,"coordinates":false,"notifications":true,"playerOptIn":"NONE","realmOptIn":"OPT_IN","timeline":true}`), http.StatusOK, nil
		},
	}

	settings, err := c.StorySettings(context.Background(), 42)
	if err != nil {
		t.Fatalf("StorySettings: %v", err)
	}
	if settings.PlayerOptIn != StoryOptInNone || settings.RealmOptIn != StoryOptInOptIn {
		t.Fatalf("StorySettings = %+v", settings)
	}
}

func TestClientUpdateStorySettings(t *testing.T) {
	want := StorySettings{
		AutoStories:   true,
		Coordinates:   false,
		Notifications: true,
		PlayerOptIn:   StoryOptInOptIn,
		RealmOptIn:    StoryOptInOptOut,
		Timeline:      true,
	}
	c := &Client{
		requestFunc: func(_ context.Context, method, path string, body []byte) ([]byte, int, error) {
			if method != http.MethodPost || path != "/worlds/42/stories/settings" {
				t.Fatalf("request = %s %s", method, path)
			}
			var got StorySettings
			if err := json.Unmarshal(body, &got); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("body = %+v, want %+v", got, want)
			}
			return nil, http.StatusNoContent, nil
		},
	}

	if err := c.UpdateStorySettings(context.Background(), 42, want); err != nil {
		t.Fatalf("UpdateStorySettings: %v", err)
	}
}

func TestClientOptInToStoryTimelinePreservesSettings(t *testing.T) {
	want := StorySettings{
		AutoStories:   true,
		Coordinates:   true,
		Notifications: false,
		PlayerOptIn:   StoryOptInOptIn,
		RealmOptIn:    StoryOptInOptOut,
		Timeline:      false,
	}
	requests := 0
	c := &Client{
		requestFunc: func(_ context.Context, method, path string, body []byte) ([]byte, int, error) {
			requests++
			if path != "/worlds/42/stories/settings" {
				t.Fatalf("path = %q", path)
			}
			switch method {
			case http.MethodGet:
				return []byte(`{"autostories":true,"coordinates":true,"notifications":false,"playerOptIn":"NONE","realmOptIn":"OPT_OUT","timeline":false}`), http.StatusOK, nil
			case http.MethodPost:
				var got StorySettings
				if err := json.Unmarshal(body, &got); err != nil {
					t.Fatalf("decode body: %v", err)
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("body = %+v, want %+v", got, want)
				}
				return nil, http.StatusNoContent, nil
			default:
				t.Fatalf("method = %q", method)
				return nil, 0, nil
			}
		},
	}

	if err := c.OptInToStoryTimeline(context.Background(), 42); err != nil {
		t.Fatalf("OptInToStoryTimeline: %v", err)
	}
	if requests != 2 {
		t.Fatalf("requests = %d, want 2", requests)
	}
}

type xstsTokenSource struct {
	parties []string
}

func (s *xstsTokenSource) Token() (*oauth2.Token, error) {
	return nil, errors.New("the OAuth token must not be used when an XSTS source is supplied")
}

func (s *xstsTokenSource) XSTSToken(_ context.Context, relyingParty string) (*xsts.Token, error) {
	s.parties = append(s.parties, relyingParty)
	return &xsts.Token{
		Token:         "shared",
		NotAfter:      time.Now().Add(time.Hour),
		DisplayClaims: xsts.DisplayClaims{UserInfo: []xsts.UserInfo{{UserInfo: xasu.UserInfo{UserHash: "hash"}}}},
	}, nil
}

// Concurrent xboxToken calls must synchronize reads and writes to the cached XBLToken.
func TestClientXboxTokenConcurrentAccessIsRaceFree(t *testing.T) {
	valid := &auth.XBLToken{AuthorizationToken: &xsts.Token{
		Token:         "cached",
		NotAfter:      time.Now().Add(time.Hour),
		DisplayClaims: xsts.DisplayClaims{UserInfo: []xsts.UserInfo{{UserInfo: xasu.UserInfo{UserHash: "uhs"}}}},
	}}
	c := &Client{xblToken: valid}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, err := c.xboxToken(context.Background())
			if err != nil || tok != valid {
				t.Errorf("xboxToken = %v, %v", tok, err)
			}
		}()
	}
	wg.Wait()
}

// A token source that supplies XSTS tokens is used directly instead of a new SISU session.
func TestClientUsesTheSuppliedXSTSSource(t *testing.T) {
	src := new(xstsTokenSource)
	token, err := NewClient(src, nil).xboxToken(context.Background())
	if err != nil || token.AuthorizationToken.Token != "shared" {
		t.Fatalf("xboxToken = %v, %v", token, err)
	}
	if !reflect.DeepEqual(src.parties, []string{realmsRelyingParty}) {
		t.Fatalf("relying parties = %v", src.parties)
	}
}

// The pending invite count is a bare integer body; anything else is an error, never zero.
func TestClientPendingInviteCount(t *testing.T) {
	for _, tc := range []struct {
		body string
		want int
	}{{"3", 3}, {" 0\n", 0}} {
		body, want := tc.body, tc.want
		c := &Client{requestFunc: func(_ context.Context, method, path string, _ []byte) ([]byte, int, error) {
			if method != http.MethodGet || path != "/invites/count/pending" {
				t.Fatalf("request = %s %s", method, path)
			}
			return []byte(body), http.StatusOK, nil
		}}
		if got, err := c.PendingInviteCount(context.Background()); err != nil || got != want {
			t.Fatalf("PendingInviteCount(%q) = %d, %v", body, got, err)
		}
	}
	for _, body := range []string{"", "-1", `{"count":2}`} {
		c := &Client{requestFunc: func(context.Context, string, string, []byte) ([]byte, int, error) {
			return []byte(body), http.StatusOK, nil
		}}
		if _, err := c.PendingInviteCount(context.Background()); err == nil {
			t.Fatalf("PendingInviteCount(%q) accepted a malformed body", body)
		}
	}
}

// Leaving deletes the player's invitation to that Realm and never sends a request for an invalid id.
func TestClientLeaveRealm(t *testing.T) {
	var requests []string
	c := &Client{requestFunc: func(_ context.Context, method, path string, body []byte) ([]byte, int, error) {
		if body != nil {
			t.Fatalf("request body = %q, want none", body)
		}
		requests = append(requests, method+" "+path)
		return nil, http.StatusNoContent, nil
	}}
	if err := c.LeaveRealm(context.Background(), 42); err != nil {
		t.Fatalf("LeaveRealm: %v", err)
	}
	for _, id := range []int{0, -1} {
		if err := c.LeaveRealm(context.Background(), id); err == nil {
			t.Fatalf("LeaveRealm(%d) accepted an invalid id", id)
		}
	}
	if !reflect.DeepEqual(requests, []string{"DELETE /invites/42"}) {
		t.Fatalf("requests = %v", requests)
	}
}

type fixedXSTS struct{}

func (fixedXSTS) Token() (*oauth2.Token, error) { return nil, errors.New("unused") }

func (fixedXSTS) XSTSToken(context.Context, string) (*xsts.Token, error) {
	return &xsts.Token{Token: "stub", NotAfter: time.Now().Add(time.Hour),
		DisplayClaims: xsts.DisplayClaims{UserInfo: []xsts.UserInfo{{UserInfo: xasu.UserInfo{UserHash: "stub"}}}}}, nil
}

// A client built from discovery sends every request to the discovered Realms endpoint.
func TestEnvironmentClientUsesTheDiscoveredEndpoint(t *testing.T) {
	var paths []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		_, _ = w.Write([]byte(`{"servers":[{"id":7,"name":"R"}]}`))
	}))
	defer server.Close()
	discovery := service.Discovery{ServiceEnvironments: map[string]map[string]json.RawMessage{
		"realms_frontend_bedrock_legacy": {"prod": json.RawMessage(`{"serviceUri":"` + server.URL + `/"}`)},
	}}
	env := new(Environment)
	if err := discovery.Environment(env); err != nil {
		t.Fatal(err)
	}
	client, err := env.NewClient(fixedXSTS{}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	realms, err := client.Realms(context.Background())
	if err != nil || len(realms) != 1 || len(paths) != 1 || paths[0] != "/worlds" {
		t.Fatalf("realms = %+v paths = %v err = %v", realms, paths, err)
	}
}

// An endpoint discovery left out or made relative must fail instead of falling back to the built-in host.
func TestEnvironmentRejectsUnusableServiceURI(t *testing.T) {
	for _, uri := range []string{"", "/", "pocket.realms.minecraft.net", "http://pocket.realms.minecraft.net", "https://"} {
		if c, err := (&Environment{ServiceURI: uri}).NewClient(fixedXSTS{}, nil); err == nil || c != nil {
			t.Errorf("serviceUri %q: client = %v, err = %v; want an error", uri, c, err)
		}
	}
}

// An invite code that names no Realm is reported as ErrRealmNotFound, not as a bare HTTP error.
func TestClientRealmUnknownCode(t *testing.T) {
	c := &Client{requestFunc: func(_ context.Context, method, path string, _ []byte) ([]byte, int, error) {
		if method != http.MethodGet || path != "/worlds/v1/link/badcode" {
			t.Fatalf("request = %s %s", method, path)
		}
		return nil, http.StatusNotFound, httpResponseError(http.StatusNotFound, nil)
	}}
	if _, err := c.Realm(context.Background(), "badcode"); !errors.Is(err, ErrRealmNotFound) {
		t.Fatalf("Realm error = %v, want ErrRealmNotFound", err)
	}
}

// A 404 whose body is cut off is a failed lookup, not proof that the invite code names no Realm.
func TestClientRealmTruncatedNotFound(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = buf.WriteString("HTTP/1.1 404 Not Found\r\nContent-Length: 100\r\n\r\npartial")
		_ = buf.Flush()
		_ = conn.Close()
	}))
	defer server.Close()
	c := &Client{httpClient: server.Client(), baseURL: server.URL, xblToken: &auth.XBLToken{AuthorizationToken: &xsts.Token{
		Token:         "stub",
		NotAfter:      time.Now().Add(time.Hour),
		DisplayClaims: xsts.DisplayClaims{UserInfo: []xsts.UserInfo{{UserInfo: xasu.UserInfo{UserHash: "stub"}}}},
	}}}
	if _, err := c.Realm(context.Background(), "code"); err == nil || errors.Is(err, ErrRealmNotFound) {
		t.Fatalf("Realm error = %v, want the body read error", err)
	}
}

func TestRealmRejectionDetails(t *testing.T) {
	for _, tt := range []struct {
		body  string
		cause error
	}{
		{`{"errorCode":6018,"reason":"invite_link_expired"}`, ErrInviteExpired},
		{`{"errorCode":6017,"reason":"invite_link_deactivated"}`, ErrInviteDeactivated},
		{`{"errorCode":6018,"reason":"invite_link_expired","errorMsg":{"text":"expired"}}`, ErrInviteExpired},
		{`{"errorCode":6017,"reason":"invite_link_deactivated","errorMsg":[]}`, ErrInviteDeactivated},
		{`{"errorCode":403,"errorMsg":"User found in block list"}`, ErrPlayerBlocked},
		{`{"errorCode":403,"errorMsg":{"text":"User found in block list"}}`, nil},
		{`{"errorCode":403,"errorMsg":"another refusal"}`, nil},
		{`{"errorCode":6018,"reason":"invite_link_expired",`, nil},
	} {
		c := &Client{requestFunc: func(context.Context, string, string, []byte) ([]byte, int, error) {
			return nil, 403, httpResponseError(403, []byte(tt.body))
		}}
		_, lookup := c.Realm(t.Context(), "code")
		_, accept := c.AcceptRealmInviteCode(t.Context(), "code")
		_, join := c.RealmAddress(t.Context(), 42)
		if errors.Is(lookup, ErrPlayerNotInRealm) || errors.Is(accept, ErrPlayerNotInRealm) || !errors.Is(join, ErrPlayerNotInRealm) {
			t.Fatalf("lost endpoint distinction: lookup %v, accept %v, join %v", lookup, accept, join)
		}
		for _, err := range []error{lookup, accept, join} {
			e, ok := errors.AsType[*ResponseError](err)
			if !ok || e.StatusCode != 403 || e.Rejection() != tt.cause {
				t.Fatalf("unexpected response for %s: %+v", tt.body, e)
			}
			for _, cause := range []error{ErrInviteExpired, ErrInviteDeactivated, ErrPlayerBlocked} {
				if errors.Is(err, cause) != (cause == tt.cause) {
					t.Fatalf("body %s: %v matched %v incorrectly", tt.body, err, cause)
				}
			}
		}
	}
	for _, body := range []string{
		`{"errorCode":6018,"reason":"invite_link_expired"}`,
		`{"errorCode":6018,"reason":"invite_link_expired","errorMsg":{"text":"expired"}}`,
	} {
		err := httpResponseError(503, []byte(body))
		e, ok := errors.AsType[*ResponseError](err)
		if !ok || e.StatusCode != 503 || e.ErrorCode != 6018 || e.Reason != "invite_link_expired" || e.Rejection() != nil || errors.Is(err, ErrInviteExpired) {
			t.Fatalf("unexpected service failure: %v", err)
		}
	}
}
