package minecraft

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/df-mc/go-nethernet/endpoint"
	"github.com/df-mc/go-playfab/v2"
	"github.com/df-mc/go-xsapi/v2"
	"github.com/df-mc/go-xsapi/v2/xal/nsal"
	"github.com/google/uuid"
	"github.com/sandertv/gophertunnel/minecraft/auth"
	"github.com/sandertv/gophertunnel/minecraft/internal"
	"github.com/sandertv/gophertunnel/minecraft/protocol"
	"github.com/sandertv/gophertunnel/minecraft/protocol/login"
	"github.com/sandertv/gophertunnel/minecraft/protocol/packet"
	"github.com/sandertv/gophertunnel/minecraft/service"
	"golang.org/x/oauth2"
)

// Dialer allows specifying specific settings for connection to a Minecraft server.
// The zero value of Dialer is used for the package level Dial function.
type Dialer struct {
	// ErrorLog is a log.Logger that errors that occur during packet handling of
	// servers are written to. By default, errors are not logged.
	ErrorLog *slog.Logger

	// HTTPClient is the HTTP client used for outbound HTTP requests needed by the dialer,
	// such as fetching OpenID configuration/JWKs when authentication is enabled and
	// downloading resource packs the server offers by URL.
	// If nil, [http.DefaultClient] is used.
	HTTPClient *http.Client

	// ClientData is the client data used to login to the server with. It includes fields such as the skin,
	// locale and UUIDs unique to the client. If empty, a default is sent produced using defaultClientData().
	ClientData login.ClientData
	// IdentityData is the identity data used to login to the server with. It includes the username, UUID and
	// XUID of the player.
	// The IdentityData object is obtained using Minecraft auth if Email and Password are set. If not, the
	// object provided here is used, or a default one if left empty.
	IdentityData login.IdentityData

	// TokenSource is the source for Microsoft Live Connect tokens. If set to a non-nil oauth2.TokenSource,
	// this field is used to obtain tokens which in turn are used to authenticate to XBOX Live.
	// The minecraft/auth package provides an oauth2.TokenSource implementation (auth.tokenSource) to use
	// device auth to login.
	// If TokenSource is nil, the connection will not use authentication.
	TokenSource oauth2.TokenSource

	// XBLClient is the Xbox Live API Client used during authenticated login. When
	// set, it signs the Xbox request used to log in to PlayFab. If nil,
	// [Dialer.TokenSource] is used to create a signer.
	XBLClient *xsapi.Client

	// PlayFabClient is the PlayFab client used to log in to Minecraft network services and request multiplayer
	// tokens. To log in to Minecraft network services correctly,
	// it must be authenticated with a PlayFab account in the title ID '20CA2' that has Xbox Live account linked.
	// If nil, one is created from [Dialer.XBLClient] or [Dialer.TokenSource] when required for authenticated login.
	// Setting PlayFabClient alone does not enable authenticated login. The dialer still needs [Dialer.XBLClient]
	// or [Dialer.TokenSource] to request the key-bound multiplayer token.
	PlayFabClient *playfab.Client

	// PacketFunc is called whenever a packet is read from or written to the connection returned when using
	// Dialer.Dial(). It includes packets that are otherwise covered in the connection sequence, such as the
	// Login packet. The function is called with the header of the packet and its raw payload, the address
	// from which the packet originated, and the destination address.
	PacketFunc func(header packet.Header, payload []byte, src, dst net.Addr)
	// PacketObserver observes selected IDs before PacketFunc. Its interests are copied at dial time.
	// Unlike PacketFunc, it does not require incoming payload copies for unrelated packets.
	PacketObserver PacketObserver
	// AcceptPacketHeader filters incoming packets after packet observers run and before body decoding
	// or internal handling, including login and disconnect handling. Returning false silently drops only
	// that packet. A nil function accepts all headers. It runs synchronously on the receive goroutine;
	// it must not block. The header is passed by value and cannot be rewritten through this hook.
	AcceptPacketHeader func(header packet.Header) bool
	// PacketBatchFunc is called after each outbound packet batch has been encoded.
	PacketBatchFunc packet.BatchEncodeObserver

	// DownloadResourcePack is called individually for every texture and behaviour pack sent by the connection when
	// using Dialer.Dial(), and can be used to stop the pack from being downloaded. The function is called with the UUID
	// and version of the resource pack, the number of the current pack being downloaded, and the total amount of packs.
	// The boolean returned determines if the pack will be downloaded or not.
	DownloadResourcePack func(id uuid.UUID, version string, current, total int) bool
	// ResourcePackDownload controls how many resource pack chunk requests may be in flight at once. The
	// zero value keeps the sequential default.
	ResourcePackDownload ResourcePackDownloadConfig
	// ResourcePackCache, if set, reuses resource packs downloaded on earlier logins. Misses and errors
	// fall back to a normal download.
	ResourcePackCache ResourcePackCache
	// ResourcePackProgress, if set, receives each step of resource pack acquisition from the cache, URLs and
	// chunks. Calls are serialised but may come from different goroutines; it must not block.
	ResourcePackProgress func(ResourcePackEvent)

	// DisconnectOnUnknownPackets specifies if the connection should disconnect if packets received are not present
	// in the packet pool. If true, such packets lead to the connection being closed immediately.
	// If set to false, the packets will be returned as a packet.Unknown.
	DisconnectOnUnknownPackets bool

	// DisconnectOnInvalidPackets specifies if invalid packets (either too few bytes or too many bytes) should be
	// allowed. If true, such packets lead to the connection being closed immediately. If false,
	// packets with too many bytes will be returned while packets with too few bytes will be skipped.
	DisconnectOnInvalidPackets bool

	// Protocol is the Protocol version used to communicate with the target server. By default, this field is
	// set to the current protocol as implemented in the minecraft/protocol package. Note that packets written
	// to and read from the Conn are always any of those found in the protocol/packet package, as packets
	// are converted from and to this Protocol.
	Protocol Protocol

	// Handoff is the point in the login at which the Conn stops handling packets itself and the dial returns.
	Handoff Handoff
	// EnableBatchReading preserves incoming network batch boundaries. When enabled, callers must use
	// Conn.ReadBatch instead of Conn.ReadPacket, Conn.ReadBytes or Conn.Read.
	EnableBatchReading bool
	// LazyBlockActorData retains BlockActorData NBT in its original wire form. Decoded packets leave NBTData
	// nil until MaterialiseNBT is called; NBTFields may inspect selected top-level fields without doing so.
	// The option is intended for proxies that usually forward these packets unchanged.
	LazyBlockActorData bool

	// MaxDecompressedLen is the maximum length of a decompressed packet batch. If 0, the default value is
	// 64MB (64 * 1024 * 1024), the vanilla client's limit. Setting this to a negative integer disables the limit.
	MaxDecompressedLen int

	// FlushRate is the rate at which packets sent are flushed. Packets are buffered for a duration up to
	// FlushRate and are compressed/encrypted together to improve compression ratios. The lower this
	// time.Duration, the lower the latency but the less efficient both network and cpu wise.
	// The default FlushRate (when set to 0) is time.Second/20. If FlushRate is set negative, packets
	// will not be flushed automatically. In this case, calling `(*Conn).Flush()` is required after any
	// calls to `(*Conn).Write()` or `(*Conn).WritePacket()` to send the packets over network.
	FlushRate time.Duration

	// EnableClientCache, if set to true, enables the client blob cache for the client. This means that the
	// server will send chunks as blobs, which may be saved by the client so that chunks don't have to be
	// transmitted every time, resulting in less network transmission. Cache negotiation remains automatic with
	// HandoffAfterLogin.
	EnableClientCache bool
	// ForwardClientCacheStatus stops the Conn from answering PlayStatus LoginSuccess with its own
	// ClientCacheStatus. Relays that forward the real client's status set this so the server negotiates
	// the cache once. It only applies with HandoffAfterLogin; other logins need the packet.
	ForwardClientCacheStatus bool

	// KeepXBLIdentityData, if set to true, enables passing XUID and title ID to the target server
	// if the authentication token is not set. This is technically not valid and some servers might kick
	// the client when an XUID is present without logging in.
	// For getting this to work with BDS, authentication should be disabled.
	KeepXBLIdentityData bool
}

// serverPacketPool returns the server packet pool for p, optionally replacing
// BlockActorData with its raw-backed decoder.
func serverPacketPool(p Protocol, lazyBlockActorData bool) packet.Pool {
	pool := p.Packets(false)
	factory, ok := pool[packet.IDBlockActorData]
	if lazyBlockActorData && ok {
		if _, current := factory().(*packet.BlockActorData); !current {
			return pool
		}
		cloned := make(packet.Pool, len(pool))
		for id, factory := range pool {
			cloned[id] = factory
		}
		pool = cloned
		pool[packet.IDBlockActorData] = func() packet.Packet { return packet.NewLazyBlockActorData() }
	}
	return pool
}

// netherNetIdentityProvider returns the issuer in the same trailing-slash form the OIDC
// verifier validates the token's 'iss' claim against.
func netherNetIdentityProvider(issuer *url.URL) string {
	if issuer == nil {
		return ""
	}
	return issuer.JoinPath().String()
}

// Dial dials a Minecraft connection to the address passed over the network passed. The network is typically
// "raknet". A Conn is returned which may be used to receive packets from and send packets to.
//
// A zero value of a Dialer struct is used to initiate the connection. A custom Dialer may be used to specify
// additional behaviour.
func Dial(network, address string) (*Conn, error) {
	var d Dialer
	return d.Dial(network, address)
}

// DialTimeout dials a Minecraft connection to the address passed over the network passed. The network is
// typically "raknet". A Conn is returned which may be used to receive packets from and send packets to.
// If a connection is not established before the timeout ends, DialTimeout returns an error.
// DialTimeout uses a zero value of Dialer to initiate the connection.
func DialTimeout(network, address string, timeout time.Duration) (*Conn, error) {
	var d Dialer
	return d.DialTimeout(network, address, timeout)
}

// DialContext dials a Minecraft connection to the address passed over the network passed. The network is
// typically "raknet". A Conn is returned which may be used to receive packets from and send packets to.
// If a connection is not established before the context passed is cancelled, DialContext returns an error.
// DialContext uses a zero value of Dialer to initiate the connection.
func DialContext(ctx context.Context, network, address string) (*Conn, error) {
	var d Dialer
	return d.DialContext(ctx, network, address)
}

// Dial dials a Minecraft connection to the address passed over the network passed. The network is typically
// "raknet". A Conn is returned which may be used to receive packets from and send packets to.
func (d Dialer) Dial(network, address string) (*Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*30)
	defer cancel()
	return d.DialContext(ctx, network, address)
}

// DialTimeout dials a Minecraft connection to the address passed over the network passed. The network is
// typically "raknet". A Conn is returned which may be used to receive packets from and send packets to.
// If a connection is not established before the timeout ends, DialTimeout returns an error.
func (d Dialer) DialTimeout(network, address string, timeout time.Duration) (*Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return d.DialContext(ctx, network, address)
}

// DialContextNetwork dials a Minecraft connection to the address passed over the Network implementation
// passed. The network is typically [RakNet]. A Conn is returned which may be used to receive packets from
// and send packets to. If a connection is not established before the context passed is cancelled,
// DialContextNetwork returns an error.
func (d Dialer) DialContextNetwork(ctx context.Context, network Network, address string) (conn *Conn, err error) {
	if d.ErrorLog == nil {
		d.ErrorLog = slog.New(internal.DiscardHandler{})
	}
	d.ErrorLog = d.ErrorLog.With("src", "dialer")
	if d.Protocol == nil {
		d.Protocol = DefaultProtocol
	}
	if d.FlushRate == 0 {
		d.FlushRate = time.Second / 20
	}
	if d.HTTPClient == nil {
		d.HTTPClient = http.DefaultClient
	}
	if d.Handoff < HandoffNone || d.Handoff > HandoffAfterLogin {
		return nil, &net.OpError{Op: "dial", Net: "minecraft", Err: fmt.Errorf("unknown Handoff %d", d.Handoff)}
	}
	packetObserver, err := d.PacketObserver.compile()
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: "minecraft", Err: err}
	}

	key, err := ecdsa.GenerateKey(elliptic.P384(), cryptorand.Reader)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: "minecraft", Err: fmt.Errorf("generating ECDSA key: %w", err)}
	}
	var (
		token            string
		identityProvider string
		verifier         *oidc.IDTokenVerifier
	)
	if d.PlayFabClient != nil && d.TokenSource == nil && d.XBLClient == nil {
		return nil, &net.OpError{Op: "dial", Net: "minecraft", Err: errors.New("PlayFabClient requires XBLClient or TokenSource for authenticated login")}
	}
	if d.TokenSource != nil || d.XBLClient != nil {
		ctx = auth.WithContextClient(ctx, d.HTTPClient)
		e, err := authEnv(ctx)
		if err != nil {
			return nil, &net.OpError{Op: "dial", Net: "minecraft", Err: fmt.Errorf("request authorization environment: %w", err)}
		}
		identityProvider = netherNetIdentityProvider(e.Issuer)
		verifier, err = e.VerifierContext(ctx)
		if err != nil {
			return nil, &net.OpError{Op: "dial", Net: "minecraft", Err: fmt.Errorf("create OIDC verifier: %w", err)}
		}

		m, ok := d.TokenSource.(MultiplayerTokenSource)
		if !ok {
			var playFabSigner xsapi.TokenAndSignaturer
			if d.XBLClient != nil {
				playFabSigner = d.XBLClient
			} else {
				x, ok := d.TokenSource.(xsapi.TokenSource)
				if !ok {
					x = auth.ContextSession(ctx, d.TokenSource)
				}
				playFabSigner = nsal.NewResolver(x)
			}

			// If a MultiplayerTokenSource was not provided, log in to PlayFab
			// account and use a default implementation instead.
			if d.PlayFabClient == nil {
				src, err := e.NewTokenSource(ctx, playFabSigner, service.TokenSourceConfig{
					HTTPClient: d.HTTPClient,
					PlayFab: playfab.ClientConfig{
						CreateAccount: true,
					},
				})
				if err != nil {
					return nil, &net.OpError{Op: "dial", Net: "minecraft", Err: fmt.Errorf("login to playfab: %w", err)}
				}
				defer src.Close()
				m = NewMultiplayerTokenSource(e, src)
			} else {
				m = NewMultiplayerTokenSource(e, e.TokenSource(d.PlayFabClient, service.TokenConfig{}))
			}
		}
		token, err = m.MultiplayerToken(ctx, &key.PublicKey)
		if err != nil {
			return nil, &net.OpError{Op: "dial", Net: "minecraft", Err: err}
		}
		identityData, err := login.ParseTokenIdentityData(ctx, token, verifier)
		if err != nil {
			return nil, &net.OpError{Op: "dial", Net: "minecraft", Err: err}
		}
		d.IdentityData = identityData
	}

	// A network that picks its transport per address picks it now, so the login can name the server
	// the way vanilla does once it has chosen.
	loginAddress := address
	if s, ok := network.(transportSelector); ok {
		// Report this dial's client to a probe that sends it, as the vanilla client does, unless the
		// consumer set its own. Version and platform mirror the login's own defaults.
		if filler, ok := s.(interface {
			withProbeClientInfo(endpoint.ClientInfo) transportSelector
		}); ok {
			s = filler.withProbeClientInfo(endpoint.ClientInfo{
				Version:  loginGameVersion(d.ClientData.GameVersion, d.Protocol),
				Protocol: int(d.Protocol.ID()),
				Platform: int(loginDeviceOS(d.ClientData.DeviceOS)),
			})
		}
		if network, err = s.Select(ctx, address); err != nil {
			if fixed, ok := s.(interface{ fixedTransport() Network }); ok {
				return nil, &TransportError{Network: fixed.fixedTransport(), Err: err}
			}
			return nil, err
		}
		selected := network
		defer func() {
			if err != nil {
				err = &TransportError{Network: selected, Err: err}
			}
		}()
		if l, ok := network.(interface{ loginAddress() string }); ok {
			loginAddress = l.loginAddress()
		}
	}

	var netConn net.Conn
	if i, ok := network.(identityDialer); ok && token == "" {
		// Offline dials still prove the connection key, which servers check against the login since 1.26.60.
		netConn, err = i.DialContextIdentity(ctx, address, "", key)
	} else if token == "" {
		netConn, err = network.DialContext(ctx, address)
	} else if i, ok := network.(identityProviderDialer); ok {
		netConn, err = i.DialContextIdentityProvider(ctx, address, token, key, identityProvider)
	} else if i, ok := network.(identityDialer); ok {
		netConn, err = i.DialContextIdentity(ctx, address, token, key)
	} else {
		netConn, err = network.DialContext(ctx, address)
	}
	if err != nil {
		return nil, err
	}

	conn = newConn(netConn, key, d.ErrorLog, d.Protocol, d.FlushRate, false)
	// A dial that fails must not leave the connection open. listenConn runs on its own goroutine
	// and carries the login through to completion regardless of whether this function is still
	// waiting on it, so an abandoned attempt stays a live, logged-in session on the server. The
	// caller has no handle to close it either, because the error returns below yield a nil Conn.
	//
	// dialed holds the Conn for the cleanup because returning nil assigns the named conn result
	// before deferred functions run. The cleanup aborts rather than Closes: Close flushes first,
	// which blocks on a peer that has stopped reading, and a dial that gave up on such a peer would
	// then never return.
	dialed := conn
	defer func() {
		if err != nil {
			dialed.abort(err)
		}
	}()
	conn.pool = serverPacketPool(conn.proto, d.LazyBlockActorData)
	conn.identityData = d.IdentityData
	conn.clientData = d.ClientData
	conn.packetFunc = d.PacketFunc
	conn.packetObserver = packetObserver
	conn.acceptPacketHeader = d.AcceptPacketHeader
	conn.downloadResourcePack = d.DownloadResourcePack
	conn.resourcePackDownload = d.ResourcePackDownload.normalized()
	conn.resourcePackCache = d.ResourcePackCache
	conn.httpClient = d.HTTPClient
	conn.resourcePackProgress = d.ResourcePackProgress
	conn.cacheEnabled = d.EnableClientCache
	conn.forwardClientCacheStatus = d.ForwardClientCacheStatus
	conn.disconnectOnInvalidPacket = d.DisconnectOnInvalidPackets
	conn.disconnectOnUnknownPacket = d.DisconnectOnUnknownPackets
	conn.maxDecompressedLen = d.maxDecompressedLen()
	conn.handoff = d.Handoff
	conn.batchReading = d.EnableBatchReading
	conn.SetPacketBatchFunc(d.PacketBatchFunc)

	defaultIdentityData(&conn.identityData)
	conn.clientData.GameVersion = loginGameVersion(conn.clientData.GameVersion, d.Protocol)
	defaultClientData(loginAddress, conn.identityData.DisplayName, &conn.clientData)

	var request []byte
	if token == "" {
		// We haven't logged into the user's XBL account. We create a login request with only one token
		// holding the identity data set in the Dialer after making sure we clear data from the identity data
		// that is only present when logged in.
		if !d.KeepXBLIdentityData {
			clearXBLIdentityData(&conn.identityData)
		}
		request = login.EncodeOffline(conn.identityData, conn.clientData, key)
	} else {
		// We login as an Android device and enforce Android client data defaults for consistency.
		setAndroidData(&conn.clientData)

		request = login.EncodeToken(conn.clientData, key, token)
		identityData, _, _, _ := login.Parse(request, verifier) // TODO: check error or see if its fine to ignore
		// If we got the identity data from Minecraft auth, we need to make sure we set it in the Conn too, as
		// we are not aware of the identity data ourselves yet.
		conn.identityData = identityData
	}

	readyForLogin, connected := make(chan struct{}, 1), make(chan struct{}, 1)
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go listenConn(conn, readyForLogin, connected, cancel)

	conn.expect(packet.IDNetworkSettings, packet.IDPlayStatus)
	if err := conn.WritePacket(&packet.RequestNetworkSettings{ClientProtocol: d.Protocol.ID()}); err != nil {
		return nil, conn.wrap(fmt.Errorf("send request network settings: %w", err), "dial")
	}
	_ = conn.Flush()

	select {
	case <-ctx.Done():
		return nil, conn.wrap(context.Cause(ctx), "dial")
	case <-conn.ctx.Done():
		return nil, conn.closeErr("dial")
	case <-readyForLogin:
		// We've received our network settings, so we can now send our login request.
		conn.expect(packet.IDResourcePacksInfo, packet.IDServerToClientHandshake, packet.IDPlayStatus, packet.IDStartGame)
		if err := conn.WritePacket(&packet.Login{ConnectionRequest: request, ClientProtocol: d.Protocol.ID()}); err != nil {
			return nil, conn.wrap(fmt.Errorf("send login: %w", err), "dial")
		}
		_ = conn.Flush()

		select {
		case <-ctx.Done():
			return nil, conn.wrap(context.Cause(ctx), "dial")
		case <-conn.ctx.Done():
			return nil, conn.closeErr("dial")
		case <-connected:
			if err := conn.awaitPackStores(ctx); err != nil {
				return nil, err
			}
			return conn, nil
		}
	}
}

// DialContext dials a Minecraft connection to the address passed over the network passed. The network is
// typically "raknet". A Conn is returned which may be used to receive packets from and send packets to.
// If a connection is not established before the context passed is cancelled, DialContext returns an error.
func (d Dialer) DialContext(ctx context.Context, network, address string) (conn *Conn, err error) {
	if d.ErrorLog == nil {
		d.ErrorLog = slog.New(internal.DiscardHandler{})
	}
	d.ErrorLog = d.ErrorLog.With("src", "dialer")
	n, ok := networkByID(network, d.ErrorLog)
	if !ok {
		return nil, &net.OpError{Op: "dial", Net: "minecraft", Err: fmt.Errorf("dial: no network under id %v", network)}
	}
	return d.DialContextNetwork(ctx, n, address)
}

// maxDecompressedLen returns MaxDecompressedLen, or the vanilla client's limit if it is unset.
func (d Dialer) maxDecompressedLen() int {
	return cmp.Or(d.MaxDecompressedLen, packet.DefaultClientMaxDecompressedLen)
}

// listenConn listens on the connection until it is closed on another goroutine. The channel passed will
// receive a value once the connection is logged in.
func listenConn(conn *Conn, readyForLogin, connected chan struct{}, cancel context.CancelCauseFunc) {
	closeCause := error(net.ErrClosed)
	defer func() {
		_ = conn.close(closeCause)
	}()
	cancelContext := true
	for {
		// We finally arrived at the packet decoding loop. We constantly decode packets that arrive
		// and push them to the Conn so that they may be processed.
		callbackErr := false
		if err := conn.dec.DecodeFunc(func(data []byte) error {
			loggedInBefore, readyToLoginBefore, handedOffBefore := conn.loggedIn, conn.readyToLogin, conn.handedOff
			if err := conn.receive(data); err != nil {
				callbackErr = true
				return err
			}
			if !handedOffBefore && conn.handedOff && connected != nil {
				close(connected)
				connected = nil
			}
			if !readyToLoginBefore && conn.readyToLogin {
				// This is the signal that the connection is ready to login, so we put a value in the channel so that
				// it may be detected.
				readyForLogin <- struct{}{}
			}
			if !loggedInBefore && conn.loggedIn {
				// This is the signal that the connection was considered logged in, so we put a value in the channel so
				// that it may be detected.
				if connected != nil {
					close(connected)
					connected = nil
				}
				cancelContext = false
			}
			return nil
		}); err != nil {
			if !callbackErr && errors.Is(err, packet.ErrBatchDropped) {
				conn.log.Debug("dropped undecodable batch", "error", err)
				continue
			}
			conn.flushBatch()
			if callbackErr || !errors.Is(err, net.ErrClosed) {
				if cancelContext {
					closeCause = err
					cancel(err)
				} else {
					conn.log.Error(err.Error())
				}
			}
			return
		}
		conn.flushBatch()
	}
}

//go:embed skin_resource_patch.json
var skinResourcePatch []byte

//go:embed skin_geometry.json
var skinGeometry []byte

func DefaultSkinGeometry() []byte {
	return bytes.Clone(skinGeometry)
}

func DefaultSkinResourcePatch() []byte {
	return bytes.Clone(skinResourcePatch)
}

// loginGameVersion returns the game version a login sends for this one: the value set, or the
// protocol's version, or the current one.
func loginGameVersion(version string, p Protocol) string {
	return cmp.Or(version, p.Ver(), protocol.CurrentVersion)
}

// loginDeviceOS returns the DeviceOS a login sends for this one: the value set, or Android.
func loginDeviceOS(os protocol.DeviceOS) protocol.DeviceOS {
	if os == 0 {
		return protocol.DeviceAndroid
	}
	return os
}

// serverAddress returns the address in the form clients report it in their login request. For
// networks addressed by a URL, such as NetherNet, the port is repeated after the URL:
// 'https://<host>:<port>:<port>'. Servers on gophertunnel v1.63.0 and older refuse the URL alone.
func serverAddress(address string) string {
	if !strings.Contains(address, "://") {
		return address
	}
	u, err := url.Parse(address)
	if err != nil || u.Port() == "" {
		return address
	}
	return address + ":" + u.Port()
}

// defaultClientData edits the ClientData passed to have defaults set to all fields that were left unchanged.
func defaultClientData(address, username string, d *login.ClientData) {
	if d.ServerAddress == "" {
		d.ServerAddress = serverAddress(address)
	}
	if d.ThirdPartyName == "" {
		d.ThirdPartyName = username
	}
	d.DeviceOS = loginDeviceOS(d.DeviceOS)
	if d.DeviceOS == protocol.DeviceAndroid && d.PlatformType == login.PlatformTypeDesktop {
		d.PlatformType = login.PlatformTypeMobile
		d.MarkClaims("PlatformType")
	}
	if d.DefaultInputMode == 0 {
		d.DefaultInputMode = packet.InputModeTouch
	}
	if d.CurrentInputMode == 0 {
		d.CurrentInputMode = packet.InputModeTouch
	}
	if d.GameVersion == "" {
		d.GameVersion = protocol.CurrentVersion
	}
	if d.ClientRandomID == 0 && !slices.Contains(d.ClaimOrder, "ClientRandomId") {
		d.ClientRandomID = rand.Int63()
	}
	if d.DeviceID == "" {
		d.DeviceID = d.ExpectedDeviceIDFormat().Generate()
	}
	if d.SelfSignedID == "" {
		d.SelfSignedID = login.DeriveSelfSignedID(d.ClientRandomID, string(d.DeviceID))
	}
	if d.LanguageCode == "" {
		d.LanguageCode = "en_GB"
	}
	// if d.PlayFabID == "" { not sent as of 1.21.100
	// 	id := make([]byte, 8)
	// 	_, _ = cryptorand.Read(id)
	// 	d.PlayFabID = hex.EncodeToString(id)
	// }
	if d.AnimatedImageData == nil {
		d.AnimatedImageData = make([]login.SkinAnimation, 0)
	}
	if d.PersonaPieces == nil {
		d.PersonaPieces = make([]login.PersonaPiece, 0)
	}
	if d.PieceTintColours == nil {
		d.PieceTintColours = make([]login.PersonaPieceTintColour, 0)
	}
	if d.SkinID == "" {
		d.SkinID = login.DefaultSkinID(d.ArmSize)
	}
	if d.SkinData == "" {
		d.SkinData = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0, 0, 0, 255}, 32*64))
		d.SkinImageHeight = 32
		d.SkinImageWidth = 64
	}
	if d.SkinResourcePatch == "" {
		d.SkinResourcePatch = base64.StdEncoding.EncodeToString(skinResourcePatch)
	}
	if d.SkinGeometry == "" {
		d.SkinGeometry = base64.StdEncoding.EncodeToString(skinGeometry)
	}
	if d.SkinGeometryVersion == "" {
		d.SkinGeometryVersion = base64.StdEncoding.EncodeToString([]byte("0.0.0"))
	}
	if d.MaxViewDistance == 0 {
		d.MaxViewDistance = 16
	}
	if d.MemoryTier == 0 {
		d.MemoryTier = 4
	}
}

// setAndroidData ensures the login.ClientData passed matches settings you would see on an Android device.
func setAndroidData(data *login.ClientData) {
	data.DeviceOS = loginDeviceOS(data.DeviceOS)
	if data.DefaultInputMode == 0 {
		data.DefaultInputMode = packet.InputModeTouch
	}
	if data.GameVersion == "" {
		data.GameVersion = protocol.CurrentVersion
	}
}

// clearXBLIdentityData clears data from the login.IdentityData that is only set when a player is logged into
// XBOX Live.
func clearXBLIdentityData(data *login.IdentityData) {
	data.XUID = ""
	data.TitleID = ""
}

// defaultIdentityData edits the IdentityData passed to have defaults set to all fields that were left
// unchanged.
func defaultIdentityData(data *login.IdentityData) {
	if data.Identity == "" {
		data.Identity = uuid.New().String()
	}
	if data.DisplayName == "" {
		data.DisplayName = "Steve"
	}
}

// splitPong splits the pong data passed by ;, taking into account escaping these.
func splitPong(s string) []string {
	var runes []rune
	var tokens []string
	inEscape := false
	for _, r := range s {
		switch {
		case r == '\\':
			inEscape = true
		case r == ';':
			tokens = append(tokens, string(runes))
			runes = runes[:0]
		case inEscape:
			inEscape = false
			fallthrough
		default:
			runes = append(runes, r)
		}
	}
	return append(tokens, string(runes))
}
