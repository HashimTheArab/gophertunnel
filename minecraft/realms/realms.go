package realms

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/df-mc/go-xsapi/v2/xal/xsts"
	"github.com/sandertv/gophertunnel/minecraft"
	"github.com/sandertv/gophertunnel/minecraft/auth"
	"github.com/sandertv/gophertunnel/minecraft/auth/authclient"
	"github.com/sandertv/gophertunnel/minecraft/protocol"
	"golang.org/x/oauth2"
)

// Client is an instance of the realms api with a token.
type Client struct {
	baseURL        string // Realms endpoint without a trailing slash
	tokenSrc       oauth2.TokenSource
	xblTokenMu     sync.Mutex
	xblToken       *auth.XBLToken
	httpClient     *http.Client
	authHTTPClient *http.Client
	requestFunc    func(ctx context.Context, method, path string, body []byte) ([]byte, int, error)

	negotiateMu sync.Mutex // Serialises Client-Version negotiation so one rejection triggers one search.

	versionMu        sync.Mutex
	preferredVersion string    // Version to send, empty for protocol.CurrentVersion.
	acceptedVersion  string    // Version Realms accepted, empty until a rejection forces a search.
	searchFailedAt   time.Time // When the last search found no accepted version.
}

const realmsRelyingParty = "https://pocket.realms.minecraft.net/"

const (
	statusRetryWith        = 277
	defaultRealmRetryAfter = 5 * time.Second
)

// realmsBaseURL is the endpoint of clients made by [NewClient]; tests may point it at a stub server.
var realmsBaseURL = "https://bedrock.frontendlegacy.realms.minecraft-services.net"

// Environment is the Realms endpoint the game discovers, as [service.Discovery.Environment] fills it.
type Environment struct {
	ServiceURI string `json:"serviceUri"`
}

// ServiceName implements [service.Environment] and returns "realms_frontend_bedrock_legacy".
func (*Environment) ServiceName() string { return "realms_frontend_bedrock_legacy" }

// NewClient returns a Client like [NewClient] that sends its requests to the discovered endpoint. It fails
// rather than fall back to the built-in host when discovery gave no absolute https endpoint, so the Xbox
// authorization is only ever sent where discovery pointed.
func (e *Environment) NewClient(src oauth2.TokenSource, httpClient *http.Client) (*Client, error) {
	base := strings.TrimRight(e.ServiceURI, "/")
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("realms: discovered serviceUri %q is not an absolute https endpoint", e.ServiceURI)
	}
	c := NewClient(src, httpClient)
	c.baseURL = base
	return c, nil
}

var (
	ErrPlayerNotInRealm  = errors.New("player not in realm")
	ErrRealmNotFound     = errors.New("realm not found")
	ErrInviteExpired     = errors.New("realm invite expired")
	ErrInviteDeactivated = errors.New("realm invite deactivated")
	ErrPlayerBlocked     = errors.New("player blocked from realm")
)

// XSTSSource supplies cached XSTS tokens per relying party; a go-xsapi token source implements it.
type XSTSSource interface {
	XSTSToken(ctx context.Context, relyingParty string) (*xsts.Token, error)
}

// NewClient returns a new Client instance with the supplied token source for authentication.
// A src that also implements [XSTSSource] supplies the Realms XSTS token directly, sharing its
// cache instead of starting a new SISU session. If httpClient is nil, http.DefaultClient will be
// used to request the realms api.
// Xbox auth requests keep using the auth package's default client unless a
// caller explicitly supplies a client here or in ctx.
func NewClient(src oauth2.TokenSource, httpClient *http.Client) *Client {
	authHTTPClient := httpClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	return &Client{
		tokenSrc:       src,
		httpClient:     httpClient,
		authHTTPClient: authHTTPClient,
	}
}

// Player is a player in a Realm.
type Player struct {
	UUID       string `json:"uuid"`
	Name       string `json:"Name"`
	Operator   bool   `json:"operator"`
	Accepted   bool   `json:"accepted"`
	Online     bool   `json:"online"`
	Permission string `json:"permission"`
}

// Realm is the realm structure returned from the api.
type Realm struct {
	// ID is the unique id for this realm.
	ID int `json:"id"`
	// RemoteSubscriptionID is The subscription ID of the realm.
	RemoteSubscriptionID string `json:"remoteSubscriptionID"`
	// Owner is always an empty string.
	Owner string `json:"owner"`
	// OwnerUUID is the XboxUserID (XUID) of the owner.
	OwnerUUID string `json:"ownerUUID"`
	// Name is the name of the Realm.
	Name string `json:"name"`
	// MOTD is always an empty string.
	MOTD string `json:"motd"`
	// DefaultPermission is the default permission level of the Realm world.
	// one of ["MEMBER", "OPERATOR"]
	DefaultPermission string `json:"defaultPermission"`
	// State is the current state of the realm
	// one of: ["OPEN", "CLOSED"]
	State string `json:"state"`
	// DaysLeft is the days remaining before renewal of the Realm as an integer.
	// (always 0 for Realms where the current user is not the owner)
	DaysLeft int `json:"daysLeft"`
	// Expired is whether the Realm has expired as a trial or not.
	Expired bool `json:"expired"`
	// ExpiredTrial is whether the Realm has expired as a trial or not.
	ExpiredTrial bool `json:"expiredTrial"`
	// GracePeriod is whether the Realm is in its grace period after expiry or not.
	GracePeriod bool `json:"gracePeriod"`
	// WorldType is the world type of the currently loaded world.
	WorldType string `json:"worldType"`
	// Players is a list of the players currently online in the realm
	// NOTE: this is only sent when directly requesting a realm.
	Players []Player `json:"players"`
	// MaxPlayers is how many player slots this realm has.
	MaxPlayers int `json:"maxPlayers"`
	// MinigameName is always null
	MinigameName string `json:"minigameName"`
	// MinigameID is always null
	MinigameID string `json:"minigameId"`
	// MinigameImage is always null
	MinigameImage string `json:"minigameImage"`
	// ActiveSlot is unused, always 1
	ActiveSlot int `json:"activeSlot"`
	// Slots is unused, always null
	Slots []struct{} `json:"slots"`
	// Member is Unknown, always false. (even when member or owner)
	Member bool `json:"member"`
	// ClubID is the ID of the associated Xbox Live club as an integer.
	ClubID int64 `json:"clubId"`
	// SubscriptionRefreshStatus is Unknown, always null.
	SubscriptionRefreshStatus struct{} `json:"subscriptionRefreshStatus"`

	// client is the instance of Client that this belongs to.
	client *Client
}

// StoryOptIn is an opt-in state used by Realms Stories settings.
type StoryOptIn string

const (
	StoryOptInNone   StoryOptIn = "NONE"
	StoryOptInOptIn  StoryOptIn = "OPT_IN"
	StoryOptInOptOut StoryOptIn = "OPT_OUT"
)

// StorySettings contains the settings controlling Realms Stories for a realm.
type StorySettings struct {
	AutoStories   bool       `json:"autostories"`
	Coordinates   bool       `json:"coordinates"`
	Notifications bool       `json:"notifications"`
	PlayerOptIn   StoryOptIn `json:"playerOptIn"`
	RealmOptIn    StoryOptIn `json:"realmOptIn"`
	Timeline      bool       `json:"timeline"`
}

// RealmAddress contains the address returned by the Realms join endpoint along
// with the signalling protocol used for connecting to it.
type RealmAddress struct {
	Address           string          `json:"address"`
	NetworkProtocol   NetworkProtocol `json:"networkProtocol"`
	PendingUpdate     bool            `json:"pendingUpdate"`
	SessionRegionData struct {
		RegionName     string `json:"regionName"`
		ServiceQuality int    `json:"serviceQuality"`
	} `json:"sessionRegionData"`
}

// Network returns the network and address to pass to minecraft.Dialer.DialContextNetwork for this realm.
func (a RealmAddress) Network(n Networks) (minecraft.Network, string, error) {
	return n.Realm(a.NetworkProtocol, a.Address)
}

// NetherNetID returns the NetherNet ID to reach this realm at through JSON-RPC signaling, for a caller
// that dials with its own NetherNet transport. It fails for the protocols Network rejects.
func (a RealmAddress) NetherNetID() (string, error) {
	return realmNetherNetID(a.NetworkProtocol, a.Address)
}

// Address requests the address and protocol used to connect to this realm. The optional ping results are sent to
// Realms to select a suitable service region; omitting them sends an empty pingRegions array. An offline Realm is
// retried when the service supplies Retry-After.
func (r *Realm) Address(ctx context.Context, pingResults ...PingResult) (RealmAddress, error) {
	if r.client == nil {
		return RealmAddress{}, fmt.Errorf("realm client is nil")
	}
	return r.client.RealmAddress(ctx, r.ID, pingResults...)
}

// RealmAddress requests the address and protocol used to connect to a realm. The optional ping results are sent to
// Realms to select a suitable service region; omitting them sends an empty pingRegions array. An offline Realm is
// retried when the service supplies Retry-After.
func (r *Client) RealmAddress(ctx context.Context, realmID int, pingResults ...PingResult) (RealmAddress, error) {
	if pingResults == nil {
		pingResults = []PingResult{}
	}
	requestBody, err := json.Marshal(struct {
		JoinIntention string       `json:"joinIntention"`
		PingRegions   []PingResult `json:"pingRegions"`
	}{
		JoinIntention: "VANILLA",
		PingRegions:   pingResults,
	})
	if err != nil {
		return RealmAddress{}, fmt.Errorf("encode join request: %w", err)
	}
	for {
		body, status, err := r.requestWithOptions(ctx, http.MethodPost, fmt.Sprintf("/worlds/%d/join", realmID), requestBody, authclient.RetryOptions{Attempts: 1})
		if err != nil {
			switch status {
			case http.StatusServiceUnavailable, statusRetryWith:
				var retry *retryAfterError
				if !errors.As(err, &retry) {
					return RealmAddress{}, err
				}
				timer := time.NewTimer(retry.delay)
				select {
				case <-ctx.Done():
					timer.Stop()
					return RealmAddress{}, ctx.Err()
				case <-timer.C:
					continue
				}
			case 404:
				return RealmAddress{}, endpointError(err, ErrRealmNotFound)
			case 403:
				return RealmAddress{}, endpointError(err, ErrPlayerNotInRealm)
			}
			return RealmAddress{}, err
		}

		var address RealmAddress
		if err := json.Unmarshal(body, &address); err != nil {
			return RealmAddress{}, err
		}
		return address, nil
	}
}

// OnlinePlayers gets all the players currently on this realm,
// Returns a 403 error if the current user is not the owner of the Realm.
func (r *Realm) OnlinePlayers(ctx context.Context) (players []Player, err error) {
	body, status, err := r.client.requestGet(ctx, fmt.Sprintf("/worlds/%d", r.ID))
	if err != nil {
		switch status {
		case 403:
			return nil, endpointError(err, ErrPlayerNotInRealm)
		case 404:
			return nil, endpointError(err, ErrRealmNotFound)
		}
		return nil, err
	}

	var response Realm
	if err := json.Unmarshal(body, &response); err != nil {
		return nil, err
	}

	return response.Players, nil
}

// StorySettings gets the Realms Stories settings for this realm.
func (r *Realm) StorySettings(ctx context.Context) (StorySettings, error) {
	if r.client == nil {
		return StorySettings{}, fmt.Errorf("realm client is nil")
	}
	return r.client.StorySettings(ctx, r.ID)
}

// UpdateStorySettings updates the Realms Stories settings for this realm.
func (r *Realm) UpdateStorySettings(ctx context.Context, settings StorySettings) error {
	if r.client == nil {
		return fmt.Errorf("realm client is nil")
	}
	return r.client.UpdateStorySettings(ctx, r.ID, settings)
}

// OptInToStoryTimeline opts the authenticated player into this realm's Stories timeline
// without changing any other Stories settings.
func (r *Realm) OptInToStoryTimeline(ctx context.Context) error {
	if r.client == nil {
		return fmt.Errorf("realm client is nil")
	}
	return r.client.OptInToStoryTimeline(ctx, r.ID)
}

// StorySettings gets the Realms Stories settings for a realm.
func (r *Client) StorySettings(ctx context.Context, realmID int) (StorySettings, error) {
	body, _, err := r.requestGet(ctx, fmt.Sprintf("/worlds/%d/stories/settings", realmID))
	if err != nil {
		return StorySettings{}, err
	}
	var settings StorySettings
	if err := json.Unmarshal(body, &settings); err != nil {
		return StorySettings{}, err
	}
	return settings, nil
}

// UpdateStorySettings updates the Realms Stories settings for a realm.
func (r *Client) UpdateStorySettings(ctx context.Context, realmID int, settings StorySettings) error {
	body, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	_, _, err = r.requestPost(ctx, fmt.Sprintf("/worlds/%d/stories/settings", realmID), body)
	return err
}

// OptInToStoryTimeline opts the authenticated player into a realm's Stories timeline
// without changing any other Stories settings.
func (r *Client) OptInToStoryTimeline(ctx context.Context, realmID int) error {
	settings, err := r.StorySettings(ctx, realmID)
	if err != nil {
		return err
	}
	if settings.PlayerOptIn == StoryOptInOptIn {
		return nil
	}
	settings.PlayerOptIn = StoryOptInOptIn
	return r.UpdateStorySettings(ctx, realmID, settings)
}

// xboxToken returns the xbox token used for the api.
func (r *Client) xboxToken(ctx context.Context) (*auth.XBLToken, error) {
	if src, ok := r.tokenSrc.(XSTSSource); ok {
		ctx = auth.WithContextClient(ctx, r.authHTTPClient)
		token, err := src.XSTSToken(ctx, realmsRelyingParty)
		if err != nil {
			return nil, err
		}
		if !token.Valid() {
			return nil, errors.New("realms: invalid XSTS token")
		}
		return &auth.XBLToken{AuthorizationToken: token}, nil
	}

	r.xblTokenMu.Lock()
	defer r.xblTokenMu.Unlock()
	if r.xblToken != nil && r.xblToken.Valid() {
		return r.xblToken, nil
	}
	if r.tokenSrc == nil {
		return nil, fmt.Errorf("token source is nil")
	}
	ctx = auth.WithContextClient(ctx, r.authHTTPClient)

	t, err := r.tokenSrc.Token()
	if err != nil {
		return nil, err
	}

	tok, err := auth.RequestXBLToken(ctx, t, realmsRelyingParty)
	if err != nil {
		return nil, err
	}
	r.xblToken = tok
	return tok, nil
}

func (r *Client) requestGet(ctx context.Context, path string) (body []byte, status int, err error) {
	return r.request(ctx, http.MethodGet, path, nil)
}

func (r *Client) requestPost(ctx context.Context, path string, requestBody []byte) (body []byte, status int, err error) {
	return r.request(ctx, http.MethodPost, path, requestBody)
}

func (r *Client) request(ctx context.Context, method, path string, requestBody []byte) (body []byte, status int, err error) {
	return r.requestWithOptions(ctx, method, path, requestBody, authclient.RetryOptions{})
}

// requestWithOptions performs a Realms request using the supplied HTTP retry policy while preserving version negotiation.
func (r *Client) requestWithOptions(ctx context.Context, method, path string, requestBody []byte, retryOptions authclient.RetryOptions) (body []byte, status int, err error) {
	if r.requestFunc != nil {
		return r.requestFunc(ctx, method, path, requestBody)
	}
	sent := r.clientVersion()
	body, status, err = r.sendWithOptions(ctx, method, path, requestBody, sent, retryOptions)
	if !unknownClientVersion(status, body) {
		return body, status, err
	}
	version, retry := r.negotiateClientVersion(ctx, sent)
	if !retry {
		return body, status, err
	}
	return r.sendWithOptions(ctx, method, path, requestBody, version, retryOptions)
}

// send performs a single request against the realms api with an explicit
// Client-Version, without negotiating a replacement for a rejected one.
func (r *Client) send(ctx context.Context, method, path string, requestBody []byte, clientVersion string) (body []byte, status int, err error) {
	return r.sendWithOptions(ctx, method, path, requestBody, clientVersion, authclient.RetryOptions{})
}

// sendWithOptions performs one version-pinned Realms request using the supplied HTTP retry policy. A non-zero
// status with an error means the whole response arrived and the status itself is the error.
func (r *Client) sendWithOptions(ctx context.Context, method, path string, requestBody []byte, clientVersion string, retryOptions authclient.RetryOptions) (body []byte, status int, err error) {
	if path == "" {
		return nil, 0, fmt.Errorf("path is empty")
	}
	if path[0] != '/' {
		path = "/" + path
	}
	base := r.baseURL
	if base == "" {
		base = realmsBaseURL
	}
	resp, err := authclient.Call(ctx, r.httpClient, func(ctx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(requestBody))
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "libhttpclient/1.0.0.0")
		req.Header.Set("Charset", "utf-8")
		req.Header.Set("Client-Version", clientVersion)
		req.Header.Set("X-ClientPlatform", "Android")
		req.Header.Set("X-NetworkProtocolVersion", strconv.Itoa(protocol.CurrentProtocol))
		if requestBody != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		xbl, err := r.xboxToken(ctx)
		if err != nil {
			return nil, err
		}
		xbl.SetAuthHeader(req)
		return req, nil
	}, authclient.CallOptions{Retry: retryOptions})
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	body, err = io.ReadAll(resp.Body)
	if err != nil {
		return nil, 0, err
	}

	if resp.StatusCode == statusRetryWith || resp.StatusCode >= 400 {
		responseErr := httpResponseError(resp.StatusCode, body)
		if resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == statusRetryWith {
			if delay, ok := retryAfter(resp.Header.Get("Retry-After")); ok {
				return body, resp.StatusCode, &retryAfterError{delay: delay, err: responseErr}
			}
		}
		return body, resp.StatusCode, responseErr
	}

	return body, resp.StatusCode, nil
}

// retryAfterError carries the delay requested by a retryable Realms response.
type retryAfterError struct {
	delay time.Duration
	err   error
}

// Error returns the underlying Realms response error.
func (e *retryAfterError) Error() string {
	return e.err.Error()
}

// Unwrap returns the underlying Realms response error.
func (e *retryAfterError) Unwrap() error {
	return e.err
}

// retryAfter parses the integer seconds used by the vanilla Realms client. It reports false for a missing value and
// falls back to five seconds for a present value that cannot be parsed.
func retryAfter(value string) (time.Duration, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, false
	}
	seconds, err := strconv.ParseUint(value, 10, 64)
	if err != nil || seconds > uint64((1<<63-1)/int64(time.Second)) {
		return defaultRealmRetryAfter, true
	}
	return time.Duration(seconds) * time.Second, true
}

const maxHTTPErrorBodyPreview = 512

// ResponseError describes a complete Realms rejection. Reason is service supplied.
type ResponseError struct {
	StatusCode int
	ErrorCode  int
	Reason     string

	message   string
	cause     error
	rejection error
}

func (e *ResponseError) Error() string        { return e.message }
func (e *ResponseError) Unwrap() error        { return e.cause }
func (e *ResponseError) Is(target error) bool { return target != nil && target == e.rejection }

// Rejection returns the specific service refusal, or nil for a generic status.
func (e *ResponseError) Rejection() error { return e.rejection }

// Only some endpoints interpret a 403 as missing membership or a 404 as a missing Realm.
func endpointError(err, cause error) error {
	if response, ok := err.(*ResponseError); ok {
		e := *response
		e.cause, e.message = cause, cause.Error()
		return &e
	}
	return cause
}

func httpResponseError(statusCode int, body []byte) error {
	e := &ResponseError{StatusCode: statusCode, message: fmt.Sprintf("HTTP Error: %d", statusCode)}
	preview := strings.TrimSpace(string(body[:min(len(body), maxHTTPErrorBodyPreview)]))
	if len(body) > maxHTTPErrorBodyPreview {
		preview += "..."
	}
	if preview != "" {
		e.message += ": " + preview
	}
	var payload struct {
		ErrorCode int             `json:"errorCode"`
		Reason    string          `json:"reason"`
		ErrorMsg  json.RawMessage `json:"errorMsg"`
	}
	if json.Unmarshal(body, &payload) != nil {
		return e
	}
	e.ErrorCode, e.Reason = payload.ErrorCode, payload.Reason
	if statusCode == http.StatusForbidden {
		switch {
		case e.ErrorCode == 6018 && e.Reason == "invite_link_expired":
			e.rejection = ErrInviteExpired
		case e.ErrorCode == 6017 && e.Reason == "invite_link_deactivated":
			e.rejection = ErrInviteDeactivated
		case e.ErrorCode == 403 && e.Reason == "":
			// The service uses the same code for unrelated access failures.
			var message string
			if json.Unmarshal(payload.ErrorMsg, &message) == nil && message == "User found in block list" {
				e.rejection = ErrPlayerBlocked
			}
		}
	}
	return e
}

// Realm gets a realm by its invite code, or ErrRealmNotFound for a code that names none.
func (c *Client) Realm(ctx context.Context, code string) (Realm, error) {
	body, status, err := c.requestGet(ctx, fmt.Sprintf("/worlds/v1/link/%s", code))
	if err != nil {
		if status == http.StatusNotFound {
			return Realm{}, endpointError(err, ErrRealmNotFound)
		}
		return Realm{}, err
	}

	var realm Realm
	if err := json.Unmarshal(body, &realm); err != nil {
		return Realm{}, err
	}
	realm.client = c

	return realm, nil
}

// AcceptRealmInviteCode accepts a Realm invite code and returns the joined Realm.
func (c *Client) AcceptRealmInviteCode(ctx context.Context, code string) (Realm, error) {
	body, _, err := c.requestPost(ctx, fmt.Sprintf("/invites/v1/link/accept/%s", code), nil)
	if err != nil {
		return Realm{}, err
	}

	var realm Realm
	if err := json.Unmarshal(body, &realm); err != nil {
		return Realm{}, err
	}
	realm.client = c
	return realm, nil
}

// LeaveRealm removes the player from a Realm they were invited to, as the Bedrock client does when a
// member chooses Leave Realm. The owner of a Realm cannot leave it.
func (c *Client) LeaveRealm(ctx context.Context, realmID int) error {
	if realmID <= 0 {
		return fmt.Errorf("realms: invalid Realm id %d", realmID)
	}
	_, _, err := c.request(ctx, http.MethodDelete, fmt.Sprintf("/invites/%d", realmID), nil)
	return err
}

// PendingInviteCount returns how many Realm invites await the player's answer.
func (c *Client) PendingInviteCount(ctx context.Context) (int, error) {
	body, _, err := c.requestGet(ctx, "/invites/count/pending")
	if err != nil {
		return 0, err
	}
	count, err := strconv.Atoi(strings.TrimSpace(string(body)))
	if err != nil || count < 0 {
		return 0, fmt.Errorf("realms: invalid pending invite count %q", truncateBody(body))
	}
	return count, nil
}

// truncateBody bounds a response body quoted in an error.
func truncateBody(body []byte) string {
	if len(body) > 64 {
		return string(body[:64]) + "..."
	}
	return string(body)
}

// Realms gets a list of all realms the token has access to.
func (c *Client) Realms(ctx context.Context) ([]Realm, error) {
	body, _, err := c.requestGet(ctx, "/worlds")
	if err != nil {
		return nil, err
	}

	var response struct {
		Servers []Realm `json:"servers"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		return nil, err
	}

	realms := response.Servers
	for i := range realms {
		realms[i].client = c
	}

	return realms, nil
}
