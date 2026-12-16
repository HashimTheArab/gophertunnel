package minecraft

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"
	"github.com/sandertv/gophertunnel/minecraft/internal"
	"github.com/sandertv/gophertunnel/minecraft/protocol"
	"github.com/sandertv/gophertunnel/minecraft/protocol/login"
	"github.com/sandertv/gophertunnel/minecraft/protocol/packet"
	"github.com/sandertv/gophertunnel/minecraft/resource"
	"github.com/sandertv/gophertunnel/minecraft/text"
)

// exemptedResourcePack is a resource pack that is exempted from being downloaded. These packs may be directly
// applied by sending them in the ResourcePackStack packet.
type exemptedResourcePack struct {
	uuid    string
	version string
}

// matches reports whether a server-named pack is this one by parsed UUID and numeric version.
func (pack exemptedResourcePack) matches(id, version string) bool {
	return resource.CanonicalUUID(pack.uuid) == resource.CanonicalUUID(id) && resource.SameVersion(pack.version, version)
}

const batchQueueRetainedCapacity = 8

// exemptedPacks is a list of all resource packs that do not need to be downloaded, but may always be applied
// in the ResourcePackStack packet.
var exemptedPacks = []exemptedResourcePack{
	{
		uuid:    "d34cfa4b-2ad1-453d-a0db-668b429a3ea0",
		version: "1.26.40",
	},
	{
		uuid:    "b41c2785-c512-4a49-af56-3a87afd47c57",
		version: "1.21.30",
	},
	{
		uuid:    "a4df0cb3-17be-4163-88d7-fcf7002b935d",
		version: "1.21.20",
	},
	{
		uuid:    "d19adffe-a2e1-4b02-8436-ca4583368c89",
		version: "1.21.10",
	},
	{
		uuid:    "85d5603d-2824-4b21-8044-34f441f4fce1",
		version: "1.21.0",
	},
	{
		uuid:    "e977cd13-0a11-4618-96fb-03dfe9c43608",
		version: "1.20.60",
	},
	{
		uuid:    "0674721c-a0aa-41a1-9ba8-1ed33ea3e7ed",
		version: "1.20.50",
	},
	{
		uuid:    "0fba4063-dba1-4281-9b89-ff9390653530",
		version: "1.0.0",
	},
	{
		uuid:    "44244b83-63dd-44f1-8371-f3afdec4807f",
		version: "0.0.1",
	},
}

var disconnectReasons = map[int32]string{
	packet.DisconnectReasonUnknown:                                       "Unknown",
	packet.DisconnectReasonCantConnectNoInternet:                         "Please check your connection to the internet and try again.",
	packet.DisconnectReasonNoPermissions:                                 "You're not invited to play on this server.",
	packet.DisconnectReasonUnrecoverableError:                            "An unrecoverable error has occurred.",
	packet.DisconnectReasonThirdPartyBlocked:                             "Third-party server is blocked.",
	packet.DisconnectReasonThirdPartyNoInternet:                          "Please check your connection to the internet and try again.",
	packet.DisconnectReasonThirdPartyBadIP:                               "Invalid IP address.",
	packet.DisconnectReasonThirdPartyNoServerOrServerLocked:              "The server you are attempting to join may not exist or be locked.",
	packet.DisconnectReasonVersionMismatch:                               "Version mismatch",
	packet.DisconnectReasonSkinIssue:                                     "There is an issue with your skin.",
	packet.DisconnectReasonInviteSessionNotFound:                         "Unable to connect to world. The world is no longer available to join.",
	packet.DisconnectReasonEduLevelSettingsMissing:                       "This world was saved from Minecraft Education. It cannot be loaded.",
	packet.DisconnectReasonLocalServerNotFound:                           "Local server not found.",
	packet.DisconnectReasonLegacyDisconnect:                              "Disconnected by server.",
	packet.DisconnectReasonUserLeaveGameAttempted:                        "Quitting",
	packet.DisconnectReasonPlatformLockedSkinsError:                      "Platform Restricted Skin!",
	packet.DisconnectReasonRealmsWorldUnassigned:                         "This Realm has no world assigned.",
	packet.DisconnectReasonRealmsServerCantConnect:                       "Unable to connect to Realm.",
	packet.DisconnectReasonRealmsServerHidden:                            "Multiplayer Invitation",
	packet.DisconnectReasonRealmsServerDisabledBeta:                      "Realms are disabled for the beta.",
	packet.DisconnectReasonRealmsServerDisabled:                          "Realms are disabled.",
	packet.DisconnectReasonCrossPlatformDisabled:                         "Cross-Platform Play Disabled.",
	packet.DisconnectReasonCantConnect:                                   "Unable to connect to world.",
	packet.DisconnectReasonSessionNotFound:                               "Unable to connect to world. The world is no longer available to join.",
	packet.DisconnectReasonServerFull:                                    "Server Full",
	packet.DisconnectReasonInvalidPlatformSkin:                           "Invalid or corrupt skin!",
	packet.DisconnectReasonEditionVersionMismatch:                        "Unable to load world.",
	packet.DisconnectReasonEditionMismatch:                               "This world was saved from Minecraft Education. It cannot be loaded.",
	packet.DisconnectReasonLevelNewerThanExeVersion:                      "A newer version of the game has saved this world. It cannot be loaded.",
	packet.DisconnectReasonNoFailOccurred:                                "No failure occurred.",
	packet.DisconnectReasonBannedSkin:                                    "Skin Not Allowed In Multiplayer",
	packet.DisconnectReasonTimeout:                                       "Timed out",
	packet.DisconnectReasonServerNotFound:                                "Server not found.",
	packet.DisconnectReasonOutdatedServer:                                "The host is using an older version of Minecraft. Everyone should update to the latest version of Minecraft and try again.",
	packet.DisconnectReasonOutdatedClient:                                "Could not connect: Outdated client!",
	packet.DisconnectReasonMultiplayerDisabled:                           "The world has been set to single player mode.",
	packet.DisconnectReasonNoWiFi:                                        "No WiFi Connection",
	packet.DisconnectReasonNoReason:                                      "Disconnected",
	packet.DisconnectReasonDisconnected:                                  "Disconnected by Server",
	packet.DisconnectReasonInvalidPlayer:                                 "This world's multiplayer setting is set to friends only. You must be friends with the host of this world to join.",
	packet.DisconnectReasonLoggedInOtherLocation:                         "Logged in from other location",
	packet.DisconnectReasonServerIdConflict:                              "Cannot join world. The account you are signed in to is currently playing in this world on a different device.",
	packet.DisconnectReasonNotAllowed:                                    "You're not invited to play on this server.",
	packet.DisconnectReasonNotAuthenticated:                              "You need to authenticate to Microsoft services.",
	packet.DisconnectReasonInvalidTenant:                                 "Unable to connect to the world. Please check your join code and try again.",
	packet.DisconnectReasonUnknownPacket:                                 "Unknown packet",
	packet.DisconnectReasonUnexpectedPacket:                              "Unexpected packet",
	packet.DisconnectReasonInvalidCommandRequestPacket:                   "Invalid command request packet",
	packet.DisconnectReasonHostSuspended:                                 "The host has been suspended.",
	packet.DisconnectReasonLoginPacketNoRequest:                          "Login packet with no request",
	packet.DisconnectReasonLoginPacketNoCert:                             "Login packet with no certificate",
	packet.DisconnectReasonMissingClient:                                 "Missing client",
	packet.DisconnectReasonKicked:                                        "You were kicked from the game",
	packet.DisconnectReasonKickedForExploit:                              "You were kicked from the game for exploiting.",
	packet.DisconnectReasonKickedForIdle:                                 "You were kicked for being idle.",
	packet.DisconnectReasonResourcePackProblem:                           "Encountered a problem while downloading or applying resource pack.",
	packet.DisconnectReasonIncompatiblePack:                              "You are unable to join the world because you have an incompatible pack.",
	packet.DisconnectReasonOutOfStorage:                                  "Out of storage space",
	packet.DisconnectReasonInvalidLevel:                                  "Invalid Level!",
	packet.DisconnectReasonBlockMismatch:                                 "Block mismatch",
	packet.DisconnectReasonInvalidHeights:                                "Invalid heights",
	packet.DisconnectReasonInvalidWidths:                                 "Invalid widths",
	packet.DisconnectReasonShutdown:                                      "Quitting",
	packet.DisconnectReasonLoadingStateTimeout:                           "Timed out while loading",
	packet.DisconnectReasonResourcePackLoadingFailed:                     "Failed to load resource pack",
	packet.DisconnectReasonSearchingForSessionLoadingScreenFailed:        "Failed to find session",
	packet.DisconnectReasonNetherNetProtocolVersion:                      "Incompatible NetherNet protocol version",
	packet.DisconnectReasonSubsystemStatusError:                          "Subsystem status error",
	packet.DisconnectReasonEmptyAuthFromDiscovery:                        "Empty auth from discovery",
	packet.DisconnectReasonEmptyUrlFromDiscovery:                         "Empty URL from discovery",
	packet.DisconnectReasonExpiredAuthFromDiscovery:                      "Expired auth from discovery",
	packet.DisconnectReasonUnknownSignalServiceSignInFailure:             "Unknown signal service sign in failure",
	packet.DisconnectReasonXBLJoinLobbyFailure:                           "XBOX Live join lobby failure",
	packet.DisconnectReasonUnspecifiedClientInstanceDisconnection:        "Unspecified client instance disconnection",
	packet.DisconnectReasonNetherNetSessionNotFound:                      "NetherNet session not found",
	packet.DisconnectReasonNetherNetCreatePeerConnection:                 "NetherNet failed to create peer connection",
	packet.DisconnectReasonNetherNetICE:                                  "NetherNet ICE error",
	packet.DisconnectReasonNetherNetConnectRequest:                       "NetherNet connect request error",
	packet.DisconnectReasonNetherNetConnectResponse:                      "NetherNet connect response error",
	packet.DisconnectReasonNetherNetNegotiationTimeout:                   "NetherNet negotiation timed out",
	packet.DisconnectReasonNetherNetInactivityTimeout:                    "NetherNet inactivity timed out",
	packet.DisconnectReasonStaleConnectionBeingReplaced:                  "Stale connection being replaced",
	packet.DisconnectReasonBadPacket:                                     "Server sent broken packet.",
	packet.DisconnectReasonNetherNetFailedToCreateOffer:                  "NetherNet failed to create offer",
	packet.DisconnectReasonNetherNetFailedToCreateAnswer:                 "NetherNet failed to create answer",
	packet.DisconnectReasonNetherNetFailedToSetLocalDescription:          "NetherNet failed to set local description",
	packet.DisconnectReasonNetherNetFailedToSetRemoteDescription:         "NetherNet failed to set remote description",
	packet.DisconnectReasonNetherNetNegotiationTimeoutWaitingForResponse: "NetherNet negotiation timed out waiting for response",
	packet.DisconnectReasonNetherNetNegotiationTimeoutWaitingForAccept:   "NetherNet negotiation timed out waiting for accept",
	packet.DisconnectReasonNetherNetIncomingConnectionIgnored:            "NetherNet incoming connection ignored",
	packet.DisconnectReasonNetherNetSignalingParsingFailure:              "NetherNet signaling parsing failure",
	packet.DisconnectReasonNetherNetSignalingUnknownError:                "NetherNet signaling unknown error",
	packet.DisconnectReasonNetherNetSignalingUnicastDeliveryFailed:       "NetherNet signaling unicast delivery failed",
	packet.DisconnectReasonNetherNetSignalingBroadcastDeliveryFailed:     "NetherNet signaling broadcast delivery failed",
	packet.DisconnectReasonNetherNetSignalingGenericDeliveryFailed:       "NetherNet signaling generic delivery failed",
	packet.DisconnectReasonEditorMismatchEditorWorld:                     "This world is in Editor Mode. It cannot be loaded.",
	packet.DisconnectReasonEditorMismatchVanillaWorld:                    "This world is a not in Editor Mode. It cannot be loaded.",
	packet.DisconnectReasonWorldTransferNotPrimaryClient:                 "World transfer not primary client",
	packet.DisconnectReasonRequestServerShutdown:                         "Server shutdown",
	packet.DisconnectReasonClientGameSetupCancelled:                      "Game setup cancelled",
	packet.DisconnectReasonClientGameSetupFailed:                         "Game setup failed",
	packet.DisconnectReasonNetherNetSignalingSigninFailed:                "NetherNet signaling sign in failed",
	packet.DisconnectReasonSessionAccessDenied:                           "Session access denied",
	packet.DisconnectReasonServiceSigninIssue:                            "Service sign in issue",
	packet.DisconnectReasonNetherNetNoSignalingChannel:                   "NetherNet no signaling channel",
	packet.DisconnectReasonNetherNetNotLoggedIn:                          "NetherNet not logged in",
	packet.DisconnectReasonNetherNetClientSignalingError:                 "NetherNet client signaling error",
	packet.DisconnectReasonSubClientLoginDisabled:                        "Sub-client login disabled",
	packet.DisconnectReasonDeepLinkTryingToOpenDemoWorldWhileSignedIn:    "Deep link trying to open demo world while signed in",
	packet.DisconnectReasonAsyncJoinTaskDenied:                           "Async join task denied",
	packet.DisconnectReasonRealmsTimelineRequired:                        "Realms timeline required",
	packet.DisconnectReasonGuestWithoutHost:                              "Guest without host",
	packet.DisconnectReasonFailedToJoinExperience:                        "Failed to join experience",
	packet.DisconnectReasonNetherNetDataChannelClosed:                    "NetherNet data channel closed",
	packet.DisconnectReasonDiscoveryEnvironmentMismatch:                  "Discovery environment mismatch",
	packet.DisconnectReasonHostWithoutKeys:                               "The host is using offline mode.",
	packet.DisconnectReasonHostSignedOut:                                 "The host is signed out",
	packet.DisconnectReasonScriptWatchdogException:                       "The server was shut down due to an unhandled scripting watchdog exception.",
	packet.DisconnectReasonScriptMemoryLimitExceeded:                     "The server was shut down due to exceeding the scripting memory limit.",
	packet.DisconnectReasonStorageLowDuringGameplay:                      "Your device is almost out of the space that Minecraft can use to save worlds and settings on this device. Why not delete some old stuff you don't need so that you can keep saving new stuff?",
	packet.DisconnectReasonStorageFullDuringGameplay:                     "You are out of data storage space and Minecraft is unable to save your progress! Minecraft will return you to the Main Menu to clear up storage space.",
	packet.DisconnectReasonLevelStorageCorruption:                        "Something went wrong while preparing to upload your world. If this keeps happening, restarting your device may help.",
	packet.DisconnectReasonEditionMismatchVanillaToEdu:                   "The server is running an incompatible edition of Minecraft. Failed to connect.",
	packet.DisconnectReasonEditionMismatchEduToVanilla:                   "The server is not running Minecraft Education. Failed to connect.",
	packet.DisconnectReasonEditorMismatchEditorToVanilla:                 "The server is not in Editor Mode. Failed to connect.",
	packet.DisconnectReasonEditorMismatchVanillaToEditor:                 "The server is in Editor Mode. Failed to connect.",
	packet.DisconnectReasonDenyListed:                                    "You are in deny list.",
	packet.DisconnectReasonNonceMissing:                                  "Your sign-in check was incomplete.",
	packet.DisconnectReasonNonceNotFound:                                 "Your sign-in check could not be found.",
	packet.DisconnectReasonNonceExpired:                                  "Your sign-in check expired.",
	packet.DisconnectReasonNonceNotValid:                                 "Your sign-in check was not valid.",
	packet.DisconnectReasonHostDisconnected:                              "The host closed the world.",
	packet.DisconnectReasonEditorJoinIntentPolicyFailure:                 "This world can't be joined in Editor Mode.",
	packet.DisconnectReasonNetherNetIdentityNotAllowed:                   "This server did not accept your connection.",
	packet.DisconnectReasonInvalidName:                                   "Your name is not allowed on this server.",
	packet.DisconnectReasonExpiredToken:                                  "Your sign-in has expired.",
	packet.DisconnectReasonHostAcceptsNoTypeOfAuth:                       "The host doesn't allow any way to sign in.",
	packet.DisconnectReasonNotAuthenticatedFastFail:                      "You need to be signed in to join.",
	packet.DisconnectReasonEditorNotAllowed:                              "Editor Mode is not allowed on this server.",
	packet.DisconnectReasonMissingStructureData:                          "Some structure data is missing.",
	packet.DisconnectReasonUnsupportedTransport:                          "This server uses a connection type your game doesn't support.",
	packet.DisconnectReasonSubClientLoginNotBound:                        "The extra player could not be linked to this game.",
	packet.DisconnectReasonSessionRuntimeError:                           "The game session ran into an error.",
	packet.DisconnectReasonSessionInvalidResponse:                        "The game session returned an invalid response.",
	packet.DisconnectReasonSessionNetworkError:                           "A network error ended the game session.",
	packet.DisconnectReasonSessionServiceError:                           "The session service ran into an error.",
	packet.DisconnectReasonSessionServiceUnavailable:                     "The session service is unavailable right now.",
	packet.DisconnectReasonSessionThrottled:                              "Too many session requests were sent. Try again soon.",
	packet.DisconnectReasonSessionRequestRejected:                        "The game session request was rejected.",
	packet.DisconnectReasonSessionUnknownError:                           "An unknown session error occurred.",
	packet.DisconnectReasonBrokenData:                                    "The game received broken data from the server.",
}

// Handoff names where a Conn's automatic packet handling ends and the caller takes over the connection.
type Handoff int

const (
	// HandoffNone handles the whole login and spawn sequence.
	HandoffNone Handoff = iota
	// HandoffAtStartGame handles login, encryption, resource packs and cache negotiation, then delivers StartGame,
	// any DimensionData before it and everything after it unchanged. The Conn sends none of the spawn sequence
	// and records the StartGame, DimensionData and ItemRegistry it delivers. Dialer only.
	HandoffAtStartGame
	// HandoffAfterLogin delivers every packet after the encryption handshake, or from the first answer to Login
	// when a server skips that handshake. The caller owns the game data; see Conn.SetGameData.
	HandoffAfterLogin
)

// Conn represents a Minecraft (Bedrock Edition) connection over a specific net.Conn transport layer. Its
// methods (Read, Write etc.) are safe to be called from multiple goroutines simultaneously, but ReadPacket and
// ReadBatch must not be called on multiple goroutines simultaneously.
type Conn struct {
	// closeOnce and abortOnce coordinate graceful and immediate shutdown independently. Abort must remain able to
	// close the raw transport while Close is blocked flushing it.
	closeOnce        sync.Once
	abortOnce        sync.Once
	gracefulCloseErr error
	abortErr         error
	ctx              context.Context
	cancelFunc       context.CancelCauseFunc

	conn        net.Conn
	log         *slog.Logger
	authEnabled bool

	proto         Protocol
	acceptedProto []Protocol
	// protocolMismatchMessage, if non-nil, supplies a custom Disconnect message for clients that connect
	// with a protocol version not in acceptedProto. See ListenConfig.ProtocolMismatchMessage.
	protocolMismatchMessage func(clientProtocol int32) string
	// acceptNewerProtocols serves clients newer than every acceptedProto with the newest one. See
	// ListenConfig.AcceptNewerProtocols.
	acceptNewerProtocols bool
	pool                 packet.Pool
	// delay holds encoded batches for the PacketHold delay between enc and the network.
	delay                delayWriter
	enc                  *packet.Encoder
	dec                  *packet.Decoder
	compression          packet.Compression
	compressionSelector  func(proto Protocol) packet.Compression
	compressionThreshold int
	maxDecompressedLen   int
	readerLimits         bool

	disconnectOnUnknownPacket bool
	disconnectOnInvalidPacket bool

	identityData login.IdentityData
	clientData   login.ClientData

	gameDataMu sync.RWMutex
	gameData   GameData

	// privateKey is the private key of this end of the connection. Each connection, regardless of which side
	// the connection is on, server or client, has a unique private key generated.
	privateKey *ecdsa.PrivateKey
	// salt is a 16 byte long randomly generated byte slice which is only used if the Conn is a server sided
	// connection. It is otherwise left unused.
	salt              []byte
	disableEncryption bool
	// verifier verifies the OpenID token encapsulated in the first chain of
	// the Login packet sent from the connection. If nil, the legacy chain will
	// be instead used for authentication.
	verifier *oidc.IDTokenVerifier

	// packets is a channel of byte slices containing serialised packets that are coming in from the other
	// side of the connection.
	packets chan *packetData
	// batchReady signals that readBatches contains a batch. The buffered signal is level-triggered:
	// readBatches remains the source of truth and may contain more than one batch.
	batchReady chan struct{}
	// batchReading, if true, preserves incoming network batch boundaries: packets must be read through
	// ReadBatch and the single-packet read methods are unavailable.
	batchReading bool
	// pendingBatch collects the packets of the network batch currently being processed when batch
	// reading is enabled. It is only accessed by the goroutine processing incoming packets.
	pendingBatch []*packetData
	// batchDeferred collects the packets deferred while the current network batch is processed when
	// batch reading is enabled. Like pendingBatch, it is owned by the processing goroutine.
	batchDeferred []*packetData

	// readQueueMu protects deferredPackets and readBatches.
	readQueueMu sync.Mutex
	// deferredPackets is a list of packets that were pushed back during the login sequence because they
	// were not used by the connection yet. These packets are read the first when calling to Read or
	// ReadPacket after being connected.
	deferredPackets []*packetData
	// readBatches is ring storage holding complete network batches in receive order.
	readBatches   [][]*packetData
	readBatchHead int
	readBatchLen  int
	readDeadline  <-chan time.Time

	// sendMu protects packet marshaling, writeObserver, queueObserver and the buffered packets and callbacks.
	sendMu sync.Mutex
	// encMu serializes encoder state changes and batch submissions (enc.Encode).
	// Lock order (when both are needed): encMu → sendMu.
	encMu sync.Mutex
	// delayMu serializes PacketHold delay changes. Lock order: delayMu → encMu → sendMu.
	delayMu sync.Mutex
	// delayNext is a delay a PacketHold turned on, which the next flush starts after submitting its batch.
	// Guarded by encMu.
	delayNext         time.Duration
	writeObserver     WriteObserver
	queueObserver     QueueObserver
	bufferedObservers []packetCompletion
	// bufferedSend holds marshaled packets until the next Flush.
	bufferedSend      [][]byte
	bufferedSendSpare [][]byte
	// holds are the PacketHolds set on the Conn and the packets they keep out of the pending batch.
	// Guarded by sendMu.
	holds packetHolds
	hdr   *packet.Header

	// readyToLogin is a bool indicating if the connection is ready to login. This is used to ensure that the client
	// has received the relevant network settings before the login sequence starts.
	readyToLogin bool
	// handshakeComplete is true if the login handshake has been completed.
	handshakeComplete bool
	// loginSuccessReceived is true after the first successful login status. Some proxies send this status more
	// than once, but repeated statuses must not restart resource-pack negotiation later in the login sequence.
	loginSuccessReceived bool
	// authenticated is set once the Login was verified and, with encryption, the encrypted handshake completed.
	authenticated atomic.Bool
	// loggedIn is a bool indicating if the connection was logged in. It is set to true after the entire login
	// sequence is completed.
	loggedIn bool
	// spawn is a bool channel indicating if the connection is currently waiting for its spawning in
	// the world: It is completing a sequence that will result in the spawning.
	spawn           chan struct{}
	waitingForSpawn atomic.Bool

	// expectedIDs is a slice of packet identifiers that are next expected to arrive, until the connection is
	// logged in.
	expectedIDs atomic.Value

	packMu sync.Mutex
	// resourcePacks is a slice of resource packs that the listener may hold. Each client will be asked to
	// download these resource packs upon joining.
	resourcePacks []*resource.Pack
	// texturePacksRequired specifies if clients that join must accept the texture pack in order for them to
	// be able to join the server. If they don't accept, they can only leave the server.
	texturePacksRequired bool
	// disableEducationPacks prevents built-in Education Edition packs from being appended to the resource pack stack.
	disableEducationPacks bool
	// forceDisableVibrantVisuals specifies whether the connection is forced to have vibrant visuals disabled.
	forceDisableVibrantVisuals bool
	// resourcePackWorldTemplateUUID and resourcePackWorldTemplateVersion are written into ResourcePacksInfo.
	resourcePackWorldTemplateUUID    uuid.UUID
	resourcePackWorldTemplateVersion string
	packQueue                        *resourcePackQueue
	// downloadResourcePack is an optional function passed to a Dial() call. If set, each resource pack received
	// from the server will call this function to see if it should be downloaded or not.
	downloadResourcePack func(id uuid.UUID, version string, currentPack, totalPacks int) bool
	// resourcePackDownload controls the number of chunk requests issued by a
	// Dialer while downloading a resource pack.
	resourcePackDownload ResourcePackDownloadConfig
	// httpClient downloads packs offered by URL; nil uses http.DefaultClient.
	httpClient *http.Client
	// resourcePackProgress receives acquisition events under resourcePackProgressMu.
	resourcePackProgress   func(ResourcePackEvent)
	resourcePackProgressMu sync.Mutex
	// fetchResourcePacks is an optional function passed from a Listener. If set, the returned resource packs from the function
	// will determine which resource packs to send to the client based on its identity and client data.
	fetchResourcePacks func(identityData login.IdentityData, clientData login.ClientData, current []*resource.Pack) []*resource.Pack
	// prepareResourcePackOffer runs once after the handshake and immediately before ResourcePacksInfo is written.
	prepareResourcePackOffer   func(context.Context, *Conn) error
	resourcePackOfferPrepared  bool
	resourcePackOfferPreparing bool
	resourcePackOffer          *ResourcePackOfferSnapshot
	resourcePackStack          *ResourcePackStackSnapshot
	// resourcePackCache optionally stores resource packs downloaded by a Dialer.
	resourcePackCache ResourcePackCache
	packStores        sync.WaitGroup // chunked downloads not yet stored; a Dial returns only once it drains
	// resourcePackDelivery controls resource pack delivery for Listener connections.
	resourcePackDelivery ResourcePackDeliveryConfig
	// ignoredResourcePacks is a slice of resource packs that are not being downloaded due to the downloadResourcePack
	// func returning false for the specific pack.
	ignoredResourcePacks []exemptedResourcePack

	cacheEnabled bool
	// forwardClientCacheStatus skips the ClientCacheStatus normally sent after LoginSuccess; see
	// Dialer.ForwardClientCacheStatus.
	forwardClientCacheStatus bool

	// allow filters what connections are allowed to connect to the Server. The
	// address, identity data, and client data of the connection are passed. If
	// allow returns false, the connection is closed with the string returned as
	// the disconnect message. WARNING: Use the client data at your own risk, it
	// cannot be trusted because it can be freely changed by the player
	// connecting.
	allow func(addr net.Addr, identityData login.IdentityData, clientData login.ClientData) (string, bool)

	// packetFunc is an optional function passed to a Dial() call. If set, each packet read from and written
	// to this connection will call this function.
	packetFunc     func(header packet.Header, payload []byte, src, dst net.Addr)
	packetObserver compiledPacketObserver
	// acceptPacketHeader optionally filters incoming packets before internal handling.
	acceptPacketHeader func(packet.Header) bool

	shieldID atomic.Int32

	// actorIDs holds the optional actor ID translation applied to every packet read from
	// and written to the connection.
	actorIDs atomic.Pointer[protocol.ActorIDTranslation]

	additional chan packet.Packet

	handoff   Handoff
	handedOff bool // set by the processing goroutine at the handoff transition
}

// newConn creates a new Minecraft connection for the net.Conn passed, reading and writing compressed
// Minecraft packets to that net.Conn.
// newConn accepts a private key which will be used to identify the connection. If a nil key is passed, the
// key is generated.
func newConn(netConn net.Conn, key *ecdsa.PrivateKey, log *slog.Logger, proto Protocol, flushRate time.Duration, limits bool) *Conn {
	disableEncryption := false
	if d, ok := netConn.(packet.EncryptionDisabler); ok {
		disableEncryption = d.DisableEncryption()
	}

	conn := &Conn{
		salt:                 make([]byte, 16),
		disableEncryption:    disableEncryption,
		packets:              make(chan *packetData, 8),
		batchReady:           make(chan struct{}, 1),
		readBatches:          make([][]*packetData, batchQueueRetainedCapacity),
		additional:           make(chan packet.Packet, 16),
		spawn:                make(chan struct{}),
		conn:                 netConn,
		privateKey:           key,
		log:                  log.With("raddr", netConn.RemoteAddr().String()),
		hdr:                  &packet.Header{},
		proto:                proto,
		readerLimits:         limits,
		compressionThreshold: 256,
		resourcePackDownload: ResourcePackDownloadConfig{}.normalized(),
		resourcePackDelivery: defaultResourcePackDeliveryConfig(),
	}
	conn.delay.w = netConn
	conn.enc = packet.NewEncoderFor(netConn, conn.delay.writeBatch)
	conn.dec = packet.NewDecoder(netConn)

	if c, ok := netConn.(interface{ Context() context.Context }); ok {
		conn.ctx, conn.cancelFunc = context.WithCancelCause(c.Context())
	} else {
		conn.ctx, conn.cancelFunc = context.WithCancelCause(context.Background())
	}

	if !limits {
		// Disable the batch packet limit so that the server can send packets as often as it wants to.
		conn.dec.DisableBatchPacketLimit()
	}
	_, _ = rand.Read(conn.salt)

	conn.expectedIDs.Store([]uint32{packet.IDRequestNetworkSettings})

	if flushRate <= 0 {
		return conn
	}
	go func() {
		ticker := time.NewTicker(flushRate)
		defer ticker.Stop()
		for range ticker.C {
			if err := conn.Flush(); err != nil {
				_ = conn.close(err)
				return
			}
		}
	}()
	return conn
}

// IdentityData returns the identity data of the connection. It holds the UUID, XUID and username of the
// connected client.
func (conn *Conn) IdentityData() login.IdentityData {
	return conn.identityData
}

// ClientData returns the client data the client connected with. Note that this client data may be changed
// during the session, so the data should only be used directly after connection, and should be updated after
// that by the caller.
func (conn *Conn) ClientData() login.ClientData {
	return conn.clientData
}

// SetPacketBatchFunc sets a callback called after each outbound packet batch is
// encoded. Passing nil disables the callback.
func (conn *Conn) SetPacketBatchFunc(f packet.BatchEncodeObserver) {
	conn.encMu.Lock()
	defer conn.encMu.Unlock()
	conn.enc.SetBatchEncodeObserver(f)
}

// Authenticated returns true if the connection was authenticated through XBOX Live services.
func (conn *Conn) Authenticated() bool {
	return conn.IdentityData().XUID != ""
}

// GameData returns specific game data set to the connection for the player to be initialised with. If the
// Conn is obtained using Listen, this game data may be set to the Listener. If obtained using Dial, the data
// is obtained from the server.
func (conn *Conn) GameData() GameData {
	conn.gameDataMu.RLock()
	defer conn.gameDataMu.RUnlock()
	return conn.gameData
}

// Proto returns the protocol of the connection.
func (conn *Conn) Proto() Protocol {
	return conn.proto
}

// StartGame starts the game for a client that connected to the server. StartGame should be called for a Conn
// obtained using a minecraft.Listener. The game data passed will be used to spawn the player in the world of
// the server. To spawn a Conn obtained from a call to minecraft.Dial(), use Conn.DoSpawn().
func (conn *Conn) StartGame(data GameData) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return conn.StartGameContext(ctx, data)
}

// StartGameTimeout starts the game for a client that connected to the server, returning an error if the
// connection is not yet fully connected while the timeout expires.
// StartGameTimeout should be called for a Conn obtained using a minecraft.Listener. The game data passed will
// be used to spawn the player in the world of the server. To spawn a Conn obtained from a call to
// minecraft.Dial(), use Conn.DoSpawn().
func (conn *Conn) StartGameTimeout(data GameData, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return conn.StartGameContext(ctx, data)
}

// StartGameContext starts the game for a client that connected to the server, returning an error if the
// context is closed while spawning the client.
// StartGameContext should be called for a Conn obtained using a minecraft.Listener. The game data passed will
// be used to spawn the player in the world of the server. To spawn a Conn obtained from a call to
// minecraft.Dial(), use Conn.DoSpawn().
func (conn *Conn) StartGameContext(ctx context.Context, data GameData) error {
	if err := conn.SendStartGame(data); err != nil {
		return err
	}

	select {
	case <-conn.ctx.Done():
		return conn.closeErr("start game")
	case <-ctx.Done():
		return conn.wrap(ctx.Err(), "start game")
	case <-conn.spawn:
		// Conn was spawned successfully.
		return nil
	}
}

// SendStartGame sends the packets that start a game for a client connected to a Listener without waiting for
// the client to finish spawning. Most callers should use StartGame instead, which waits until the client sends
// its spawn acknowledgement.
func (conn *Conn) SendStartGame(data GameData) error {
	if data.WorldName == "" {
		data.WorldName = conn.GameData().WorldName
	}

	conn.SetGameData(data)
	conn.waitingForSpawn.Store(true)
	return conn.startGame()
}

// DoSpawn starts the game for the client in the server. DoSpawn should be called for a Conn obtained using
// minecraft.Dial(). Use Conn.StartGame to spawn a Conn obtained using a minecraft.Listener.
// DoSpawn will start the spawning sequence using the game data found in conn.GameData(), which was sent
// earlier by the server.
// DoSpawn has a default timeout of 1 minute. DoSpawnContext or DoSpawnTimeout may be used for cancellation
// at any other times.
func (conn *Conn) DoSpawn() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return conn.DoSpawnContext(ctx)
}

// DoSpawnTimeout starts the game for the client in the server with a timeout after which an error is
// returned if the client has not yet spawned by that time. DoSpawnTimeout should be called for a Conn
// obtained using minecraft.Dial(). Use Conn.StartGame to spawn a Conn obtained using a minecraft.Listener.
// DoSpawnTimeout will start the spawning sequence using the game data found in conn.GameData(), which was
// sent earlier by the server.
func (conn *Conn) DoSpawnTimeout(timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return conn.DoSpawnContext(ctx)
}

// DoSpawnContext starts the game for the client in the server, using a specific context for cancellation.
// DoSpawnContext should be called for a Conn obtained using minecraft.Dial(). Use Conn.StartGame to spawn a
// Conn obtained using a minecraft.Listener.
// DoSpawnContext will start the spawning sequence using the game data found in conn.GameData(), which was
// sent earlier by the server.
func (conn *Conn) DoSpawnContext(ctx context.Context) error {
	select {
	case <-conn.ctx.Done():
		return conn.closeErr("do spawn")
	case <-ctx.Done():
		return conn.wrap(ctx.Err(), "do spawn")
	case <-conn.spawn:
		// Conn was spawned successfully.
		return nil
	}
}

// SetActorIDTranslation sets the translation applied to every actor ID read from or
// written to the connection, typically a symmetric swap so both directions share one
// mapping. A nil translation removes it. Safe for concurrent use.
func (conn *Conn) SetActorIDTranslation(translation *protocol.ActorIDTranslation) {
	conn.actorIDs.Store(translation)
}

// sendMode selects how the public packet writers submit packets to the batch encoder.
type sendMode uint8

const (
	// buffered appends packets to the pending batch, which is sent by the next Flush.
	buffered sendMode = iota
	// flushBuffered appends packets to the pending batch and submits that entire batch before returning.
	flushBuffered
	// bypassBuffered submits packets as a separate batch before packets still in the pending buffer.
	// It never overtakes a batch already submitted to the encoder, including one a PacketHold delays.
	bypassBuffered
)

// WriteObserver captures an outgoing logical packet after it has been marshaled, under the connection's
// packet write lock. It receives the original logical packet once when that packet produces wire data,
// even if protocol conversion produces several wire packets. It may return a function called when the
// packet's final wire batch is accepted by the transport, including any send delay. If one logical
// packet spans split batches, all of them must succeed before it completes. This does not acknowledge
// receipt or processing by the remote peer.
//
// Both callbacks run synchronously under internal locks and must be short and nonblocking. Neither may
// write to or reconfigure this connection, or wait for connection I/O, including on another connection:
// callbacks on two connections can deadlock if they wait for each other. Completion functions may run on
// a library timer or flusher goroutine. Callbacks must handle any panics they need to recover rather
// than rely on the caller to recover them.
//
// The observer must not retain the packet or mutable data owned by it; capture immutable values for the
// returned function. Captures run in packet marshaling order, and completions run in transport order,
// which can differ with WritePacketDirect. Failed or aborted batches never run their completions.
// Raw Write calls do not invoke the observer.
type WriteObserver func(packet.Packet) func()

// SetWriteObserver replaces the observer for future packet captures. Passing nil stops new captures.
// Packets already captured retain their original completion functions, even when they are still buffered.
func (conn *Conn) SetWriteObserver(observer WriteObserver) {
	conn.sendMu.Lock()
	conn.writeObserver = observer
	conn.sendMu.Unlock()
}

// QueueObserver sees each outgoing logical packet the WriteObserver sees, under the same lock and rules,
// and whether the manual PacketHold keeps it. For a held packet, the returned function runs when the hold
// lets it go into the pending batch, and never if it is dropped while held; for any other packet it is
// ignored. The pending batch is the order packets reach the transport, except that WritePacketDirect
// sends its own batch first. Callbacks must not panic.
type QueueObserver func(pk packet.Packet, held bool) (released func())

// SetQueueObserver replaces the QueueObserver for future packet captures. Passing nil stops new
// captures. Held packets already captured keep their release functions.
func (conn *Conn) SetQueueObserver(observer QueueObserver) {
	conn.sendMu.Lock()
	conn.queueObserver = observer
	conn.sendMu.Unlock()
}

// WritePacket marshals pk and appends it to the pending batch. The next Flush submits that batch,
// respecting any PacketHold. The connection's WriteObserver observes the packet as usual.
func (conn *Conn) WritePacket(pk packet.Packet) error {
	return conn.writePackets(buffered, false, pk)
}

// WritePacketIf marshals one logical packet for buffered sending, subject to any PacketHold. After any hold selector and all
// outgoing wire callbacks run, admit decides whether to commit the write. PacketObserver and PacketFunc
// see the attempted wire packets even if admit rejects them. The callbacks and admit run under the
// packet write lock. They must be short and nonblocking and must not write to, flush, or Close the
// connection, change its packet holds or write configuration, or wait for connection I/O.
//
// On an open connection, a false predicate returns false, nil without modifying the holds or pending
// batch. Connection shutdown takes precedence and returns an error. Hold release notifications and the
// admitted packet's queue and write observers run after admission. A nil admit is equivalent to
// WritePacket, with true on success. True reports local admission even if conversion produces no wire packets.
func (conn *Conn) WritePacketIf(pk packet.Packet, admit func() bool) (bool, error) {
	if admit == nil {
		err := conn.WritePacket(pk)
		return err == nil, err
	}
	if conn.ctx == nil {
		return false, net.ErrClosed
	}
	conn.sendMu.Lock()
	defer conn.sendMu.Unlock()
	if conn.ctx.Err() != nil {
		return false, conn.closeErr("write packet")
	}

	decision := conn.selectLocked(pk, false)
	var shieldID *int32
	if registry, ok := pk.(*packet.ItemRegistry); ok {
		if id, ok := ShieldRuntimeID(registry.Items); ok {
			shieldID = &id
		}
	}
	buf := internal.BufferPool.Get().(*bytes.Buffer)
	defer putPacketBuffer(buf)
	var first [1][]byte
	staged := first[:0]
	conn.encodePacketTo(buf, &staged, pk, shieldID)
	if conn.ctx.Err() != nil {
		return false, conn.closeErr("write packet")
	}
	accepted := admit()
	if conn.ctx.Err() != nil {
		return false, conn.closeErr("write packet")
	}
	if !accepted {
		return false, nil
	}

	target := conn.packetWriteTarget(&conn.bufferedSend, decision)
	if shieldID != nil {
		conn.shieldID.Store(*shieldID)
	}
	if len(staged) != 0 {
		*target = append(*target, staged...)
		conn.observeQueuedPacket(pk, &conn.bufferedObservers, len(*target), decision == PacketHoldKeep)
	}
	return true, nil
}

// WritePacketSelectable writes pk as WritePacket does, and also shows it to a manual PacketHold whose
// rule is SelectableOnly, which sees no other packets. A writer passing packets through for someone else
// uses it to let a hold select among those packets alone.
func (conn *Conn) WritePacketSelectable(pk packet.Packet) error {
	return conn.writePackets(buffered, true, pk)
}

// WritePacketImmediate appends pks to the pending batch and submits the entire batch before returning.
// It preserves the order of already buffered packets and respects any PacketHold.
func (conn *Conn) WritePacketImmediate(pks ...packet.Packet) error {
	return conn.writePackets(flushBuffered, false, pks...)
}

// WritePacketDirect submits pks as a separate batch before packets still in the pending buffer.
// It never overtakes a batch already submitted to the encoder, including one a PacketHold delays.
// Use it only when ordering relative to packets still buffered does not matter.
func (conn *Conn) WritePacketDirect(pks ...packet.Packet) error {
	return conn.writePackets(bypassBuffered, false, pks...)
}

// writePackets marshals packets and queues or submits them according to mode. Selectable packets are
// shown to SelectableOnly holds. A successful buffered or delayed write means the packets were accepted
// for sending, not that they reached the transport or peer.
func (conn *Conn) writePackets(mode sendMode, selectable bool, pks ...packet.Packet) error {
	if conn.ctx == nil {
		return net.ErrClosed
	}
	select {
	case <-conn.ctx.Done():
		return conn.closeErr("write packet")
	default:
	}
	if mode != buffered {
		// Serialize submission before marshaling, so separate batches cannot overtake one another
		// between their capture callbacks and the batch encoder.
		conn.encMu.Lock()
		defer conn.encMu.Unlock()
	}
	if mode == bypassBuffered {
		var stackBuf [4][]byte
		batch := stackBuf[:0]
		var observers []packetCompletion
		if err := conn.queuePackets(&batch, &observers, selectable, pks...); err != nil {
			return err
		}
		return conn.encodeBatch(batch, observers, "write packet")
	}
	if err := conn.queuePackets(&conn.bufferedSend, &conn.bufferedObservers, selectable, pks...); err != nil {
		return err
	}
	if mode == flushBuffered {
		return conn.flushLocked()
	}
	return nil
}

// queuePackets serializes packet marshaling and observation, rejecting writes if shutdown began while
// the caller waited for an encoder or packet write lock.
func (conn *Conn) queuePackets(dst *[][]byte, observers *[]packetCompletion, selectable bool, pks ...packet.Packet) error {
	conn.sendMu.Lock()
	defer conn.sendMu.Unlock()
	if conn.ctx.Err() != nil {
		return conn.closeErr("write packet")
	}
	conn.encodePacketsTo(dst, observers, selectable, pks...)
	return nil
}

// encodePacketsTo marshals the provided packet (including header) into one or more byte slices,
// accounting for protocol conversions and invoking packetFunc callbacks. The resulting byte slices are
// appended to dst, or kept back while a manual PacketHold keeps the packet. The appended slices are
// copies safe to retain beyond the call. Each logical packet that produces bytes is observed once, and
// its optional completion is appended to observers. The caller holds sendMu, so captures and buffered
// packet order cannot race.
func (conn *Conn) encodePacketsTo(dst *[][]byte, observers *[]packetCompletion, selectable bool, pks ...packet.Packet) {
	buf := internal.BufferPool.Get().(*bytes.Buffer)
	defer putPacketBuffer(buf)

	for _, pk := range pks {
		decision := conn.selectLocked(pk, selectable)
		target := conn.packetWriteTarget(dst, decision)
		before := len(*target)
		if registry, ok := pk.(*packet.ItemRegistry); ok {
			// A relaying listener learns the shield ID from the registry it forwards, as it sends no StartGame of its own.
			conn.observeShield(registry.Items)
		}
		conn.encodePacketTo(buf, target, pk, nil)
		if len(*target) != before {
			conn.observeQueuedPacket(pk, observers, len(*target), decision == PacketHoldKeep)
		}
	}
}

func putPacketBuffer(buf *bytes.Buffer) {
	buf.Reset()
	internal.BufferPool.Put(buf)
}

func (conn *Conn) packetWriteTarget(dst *[][]byte, decision PacketHoldDecision) *[][]byte {
	switch decision {
	case PacketHoldKeep:
		conn.holds.scratch = conn.holds.scratch[:0]
		return &conn.holds.scratch
	case PacketHoldRelease:
		conn.releaseHeldLocked()
	}
	return dst
}

func (conn *Conn) encodePacketTo(buf *bytes.Buffer, target *[][]byte, pk packet.Packet, shieldIDOverride *int32) {
	for _, converted := range conn.proto.ConvertFromLatest(pk, conn) {
		buf.Reset()
		shieldID := conn.shieldID.Load()
		if shieldIDOverride != nil {
			shieldID = *shieldIDOverride
		}
		l := EncodePacket(buf, conn.hdr, converted, conn.proto, shieldID, conn.actorIDs.Load())
		if conn.observes(conn.hdr.PacketID) {
			conn.observe(*conn.hdr, buf.Bytes()[l:], conn.LocalAddr(), conn.RemoteAddr())
		}
		*target = append(*target, append([]byte(nil), buf.Bytes()...))
	}
}

func (conn *Conn) observeQueuedPacket(pk packet.Packet, observers *[]packetCompletion, after int, held bool) {
	if held {
		conn.parkLocked(pk)
		return
	}
	if conn.writeObserver != nil {
		if sent := conn.writeObserver(pk); sent != nil {
			*observers = append(*observers, packetCompletion{after: after, sent: sent})
		}
	}
	if conn.queueObserver != nil {
		conn.queueObserver(pk, false)
	}
}

// WritePacketRaw buffers one encoded packet, header and payload as RawPacket.Data holds it, for the next
// flush, which compresses and encrypts it with the rest of the batch. It bypasses protocol conversion and
// actor ID translation, and raw packets are not passed to the WriteObserver. The Conn takes ownership of
// data.
func (conn *Conn) WritePacketRaw(data []byte) error {
	if conn.ctx == nil {
		return net.ErrClosed
	}
	conn.sendMu.Lock()
	defer conn.sendMu.Unlock()
	if conn.ctx.Err() != nil {
		// Checked under sendMu, as queuePackets does, so shutdown while waiting for it is also caught.
		return conn.closeErr("write raw packet")
	}
	// Observe under sendMu, as WritePacket does, so the shield ID follows the order packets are queued in.
	conn.observeRawWrite(data)
	conn.bufferedSend = append(conn.bufferedSend, data)
	return nil
}

// observeRawWrite runs the write-side observation encodePacketsTo performs for a decoded packet.
func (conn *Conn) observeRawWrite(data []byte) {
	id := rawPacketID(data)
	observed := conn.observes(id)
	if !observed && id != packet.IDItemRegistry {
		return
	}
	buf := bytes.NewBuffer(data)
	var header packet.Header
	if header.Read(buf) != nil {
		return
	}
	if header.PacketID == packet.IDItemRegistry {
		registryData := &packetData{h: &header, payload: bytes.NewBuffer(buf.Bytes())}
		pks, _ := registryData.decodeWith(conn.proto, conn.proto.Packets(false), conn.shieldID.Load(), conn.readerLimits, nil, conn)
		for _, pk := range pks {
			if registry, ok := pk.(*packet.ItemRegistry); ok {
				conn.observeShield(registry.Items)
			}
		}
	}
	if observed {
		conn.observe(header, buf.Bytes(), conn.LocalAddr(), conn.RemoteAddr())
	}
}

// ReadPacket reads a packet from the Conn, depending on the packet ID that is found in front of the packet
// data. If a read deadline is set, an error is returned if the deadline is reached before any packet is
// received. ReadPacket must not be called on multiple goroutines simultaneously.
//
// If the packet read was not implemented, a *packet.Unknown is returned, containing the raw payload of the
// packet read.
func (conn *Conn) ReadPacket() (pk packet.Packet, err error) {
	if conn.batchReading {
		return nil, conn.wrap(errSinglePacketReadInBatchMode, "read packet")
	}
	if len(conn.additional) > 0 {
		return <-conn.additional, nil
	}
	if data, ok := conn.takeDeferredPacket(); ok {
		pk, err := data.decode(conn)
		if err != nil {
			conn.log.Error("read packet: " + err.Error())
			return conn.ReadPacket()
		}
		if len(pk) == 0 {
			return conn.ReadPacket()
		}
		for _, additional := range pk[1:] {
			conn.additional <- additional
		}
		return pk[0], nil
	}

	select {
	case <-conn.ctx.Done():
		return nil, conn.closeErr("read packet")
	case <-conn.readDeadline:
		return nil, conn.wrap(context.DeadlineExceeded, "read packet")
	case data := <-conn.packets:
		pk, err := data.decode(conn)
		if err != nil {
			conn.log.Error("read packet: " + err.Error())
			return conn.ReadPacket()
		}
		if len(pk) == 0 {
			return conn.ReadPacket()
		}
		for _, additional := range pk[1:] {
			conn.additional <- additional
		}
		return pk[0], nil
	}
}

// ReadBatch reads all packets from one network batch. If a read deadline is set, an error is returned if
// the deadline is reached before a batch is received. ReadBatch must not be called on multiple goroutines
// simultaneously.
//
// If a packet read was not implemented, a *packet.Unknown is returned for it, containing its raw payload.
// Packets that fail to decode are skipped and logged; when such an error closes the connection, the packets
// after the offending one in the batch are not delivered. Batch reading must be enabled through
// Dialer.EnableBatchReading or ListenConfig.EnableBatchReading. Do not mix ReadBatch with ReadPacket,
// ReadBytes or Read on the same connection.
func (conn *Conn) ReadBatch() ([]packet.Packet, error) {
	if !conn.batchReading {
		return nil, conn.wrap(errBatchReadingDisabled, "read packets")
	}
	for {
		batch, err := conn.nextBatch("read packets")
		if err != nil {
			return nil, err
		}
		packets := make([]packet.Packet, 0, len(batch))
		for _, data := range batch {
			pks, err := data.decode(conn)
			if err != nil {
				conn.log.Error("read packets: " + err.Error())
				if conn.ctx.Err() != nil {
					// The error closed the connection: packets sequenced after the offending one must
					// not be delivered.
					break
				}
				continue
			}
			packets = append(packets, pks...)
		}
		if len(packets) != 0 {
			return packets, nil
		}
	}
}

// ReadBatchRaw reads one network batch like ReadBatch, but leaves each packet encoded unless decode
// reports true for its ID. A selected packet that fails to decode is returned with DecodeErr set, unless
// the failure closed the connection: then, as with ReadBatch, it and the packets after it are dropped.
// Unselected packets are never decoded, so the invalid and unknown packet disconnect policies don't apply
// to them. Raw packets bypass protocol conversion and actor ID translation, so relaying them to another
// Conn is only valid when both share a protocol. A nil decode selects no packets.
func (conn *Conn) ReadBatchRaw(decode func(id uint32) bool) ([]RawPacket, error) {
	if !conn.batchReading {
		return nil, conn.wrap(errBatchReadingDisabled, "read raw packets")
	}
	for {
		batch, err := conn.nextBatch("read raw packets")
		if err != nil {
			return nil, err
		}
		packets := make([]RawPacket, 0, len(batch))
		for _, data := range batch {
			raw := RawPacket{ID: data.h.PacketID, Data: data.full}
			if decode != nil && decode(raw.ID) {
				raw.Decoded, raw.DecodeErr = data.decode(conn)
				if raw.DecodeErr != nil {
					conn.log.Error("read raw packets: " + raw.DecodeErr.Error())
					if conn.ctx.Err() != nil {
						break
					}
				}
			}
			packets = append(packets, raw)
		}
		if len(packets) != 0 {
			return packets, nil
		}
	}
}

// nextBatch blocks until a network batch is queued. Batches queued before a close or an expired deadline
// are still returned: a batch is flushed before the context is cancelled, so a final queue check drains it
// ahead of the error.
func (conn *Conn) nextBatch(op string) ([]*packetData, error) {
	for {
		if batch, ok := conn.takeBatch(); ok {
			return batch, nil
		}
		select {
		case <-conn.batchReady:
		case <-conn.ctx.Done():
			if batch, ok := conn.takeBatch(); ok {
				return batch, nil
			}
			return nil, conn.closeErr(op)
		case <-conn.readDeadline:
			if batch, ok := conn.takeBatch(); ok {
				return batch, nil
			}
			return nil, conn.wrap(context.DeadlineExceeded, op)
		}
	}
}

// ResourcePacks returns a slice of all resource packs the connection holds. For a Conn obtained using a
// Listener, this holds all resource packs set to the Listener. For a Conn obtained using Dial, the resource
// packs include all packs sent by the server connected to.
func (conn *Conn) ResourcePacks() []*resource.Pack {
	conn.packMu.Lock()
	defer conn.packMu.Unlock()
	return slices.Clone(conn.resourcePacks)
}

// ResourcePackOffer returns the exact ResourcePacksInfo advertisement received by a Dialer connection. The
// snapshot is available after ResourcePacksInfo is handled and owns copies of all downloaded pack content.
func (conn *Conn) ResourcePackOffer() (ResourcePackOfferSnapshot, bool) {
	conn.packMu.Lock()
	defer conn.packMu.Unlock()
	if conn.resourcePackOffer == nil {
		return ResourcePackOfferSnapshot{}, false
	}
	return conn.resourcePackOffer.withPacks(conn.resourcePacks), true
}

// TexturePacksRequired reports whether either ResourcePacksInfo or ResourcePackStack required the server packs.
func (conn *Conn) TexturePacksRequired() bool {
	conn.packMu.Lock()
	defer conn.packMu.Unlock()
	return conn.texturePacksRequired
}

// ResourcePackStack returns the resource packs selected by the server in their exact application order.
// The snapshot is available only after a ResourcePackStack packet has been validated. The returned snapshot
// owns copies of its packs and may be retained or modified by the caller without affecting the connection.
func (conn *Conn) ResourcePackStack() (ResourcePackStackSnapshot, bool) {
	conn.packMu.Lock()
	defer conn.packMu.Unlock()
	if conn.resourcePackStack == nil {
		return ResourcePackStackSnapshot{}, false
	}
	return *conn.resourcePackStack, true
}

// ConfigureResourcePackOffer replaces the resource packs and required bit for this exact Listener connection.
// It may only be called from PrepareResourcePackOffer before ResourcePacksInfo is sent.
func (conn *Conn) ConfigureResourcePackOffer(packs []*resource.Pack, texturePacksRequired bool) error {
	conn.packMu.Lock()
	defer conn.packMu.Unlock()
	if !conn.resourcePackOfferPreparing {
		return errors.New("configure resource pack offer outside preparation")
	}
	for _, pack := range packs {
		if pack == nil {
			return errors.New("configure resource pack offer with nil pack")
		}
	}
	conn.resourcePacks = slices.Clone(packs)
	conn.resourcePackOffer = nil
	conn.resourcePackStack = nil
	conn.texturePacksRequired = texturePacksRequired
	return nil
}

// ConfigureResourcePackOfferSnapshot replaces the ResourcePacksInfo advertisement for this Listener
// connection. It may only be called from PrepareResourcePackOffer before ResourcePacksInfo is sent. The
// required bit is selected locally and does not have to match offer.TexturePackRequired().
func (conn *Conn) ConfigureResourcePackOfferSnapshot(offer ResourcePackOfferSnapshot, texturePacksRequired bool) error {
	conn.packMu.Lock()
	defer conn.packMu.Unlock()
	if !conn.resourcePackOfferPreparing {
		return errors.New("configure resource pack offer snapshot outside preparation")
	}
	for _, entry := range offer.TexturePacks() {
		if entry.pack == nil {
			return fmt.Errorf("configure resource pack offer snapshot: pack %v_%v has no content; use ProjectResourcePacks", entry.info.UUID, entry.info.Version)
		}
		if entry.info.Size != uint64(max(entry.pack.Size(), 0)) {
			return fmt.Errorf("configure resource pack offer snapshot: pack %v_%v advertises size %v, content has %v; use ProjectResourcePacks", entry.info.UUID, entry.info.Version, entry.info.Size, entry.pack.Size())
		}
	}
	snapshot := offer
	snapshot.info.TexturePackRequired = texturePacksRequired
	conn.resourcePacks = snapshot.Packs()
	conn.resourcePackOffer = &snapshot
	conn.resourcePackStack = nil
	conn.texturePacksRequired = texturePacksRequired
	return nil
}

// ConfigureResourcePackStack replaces the resource-pack offer and its exact application stack for this
// Listener connection. It may only be called from PrepareResourcePackOffer before ResourcePacksInfo is sent.
// The required bit is selected locally and does not have to match stack.Required().
func (conn *Conn) ConfigureResourcePackStack(stack ResourcePackStackSnapshot, texturePacksRequired bool) error {
	conn.packMu.Lock()
	defer conn.packMu.Unlock()
	if !conn.resourcePackOfferPreparing {
		return errors.New("configure resource pack stack outside preparation")
	}
	snapshot := stack
	snapshot.stack.TexturePackRequired = texturePacksRequired
	required := texturePacksRequired
	if conn.resourcePackOffer == nil {
		conn.resourcePacks = snapshot.Packs()
	} else {
		required = required || conn.resourcePackOffer.info.TexturePackRequired
	}
	conn.resourcePackStack = &snapshot
	conn.texturePacksRequired = required
	return nil
}

// Write buffers a copy of b, one encoded packet, through WritePacketRaw. It copies b because io.Writer
// forbids retaining it; use WritePacketRaw to hand over ownership instead.
func (conn *Conn) Write(b []byte) (n int, err error) {
	if err := conn.WritePacketRaw(bytes.Clone(b)); err != nil {
		return 0, err
	}
	return len(b), nil
}

// ReadBytes reads a packet from the connection without decoding it directly.
// For direct reading, consider using ReadPacket() which decodes the packet.
func (conn *Conn) ReadBytes() ([]byte, error) {
	if conn.batchReading {
		return nil, conn.wrap(errSinglePacketReadInBatchMode, "read")
	}
	if data, ok := conn.takeDeferredPacket(); ok {
		return data.full, nil
	}
	select {
	case <-conn.ctx.Done():
		return nil, conn.closeErr("read")
	case <-conn.readDeadline:
		return nil, conn.wrap(context.DeadlineExceeded, "read")
	case data := <-conn.packets:
		return data.full, nil
	}
}

// Read reads a packet from the connection into the byte slice passed, provided the byte slice is big enough
// to carry the full packet.
// It is recommended to use ReadPacket() and ReadBytes() rather than Read() in cases where reading is done directly.
func (conn *Conn) Read(b []byte) (n int, err error) {
	if conn.batchReading {
		return 0, conn.wrap(errSinglePacketReadInBatchMode, "read")
	}
	if data, ok := conn.takeDeferredPacket(); ok {
		if len(b) < len(data.full) {
			return 0, conn.wrap(errBufferTooSmall, "read")
		}
		return copy(b, data.full), nil
	}
	select {
	case <-conn.ctx.Done():
		return 0, conn.closeErr("read")
	case <-conn.readDeadline:
		return 0, conn.wrap(context.DeadlineExceeded, "read")
	case data := <-conn.packets:
		if len(b) < len(data.full) {
			return 0, conn.wrap(errBufferTooSmall, "read")
		}
		return copy(b, data.full), nil
	}
}

// Flush submits the currently buffered packets to the batch encoder. Encoded batches still wait for any
// PacketHold delay before reaching the transport; Flush does not bypass that delay. A delay turned on since
// the last Flush starts once this batch is submitted. It returns any earlier send failure, even when no
// packets are buffered.
func (conn *Conn) Flush() error {
	if conn.ctx == nil {
		return net.ErrClosed
	}
	select {
	case <-conn.ctx.Done():
		return conn.closeErr("flush")
	default:
	}

	conn.encMu.Lock()
	defer conn.encMu.Unlock()
	return conn.flushLocked()
}

// flushLocked submits the pending batch, then starts a delay turned on since the last flush. The caller
// holds encMu.
func (conn *Conn) flushLocked() error {
	err := conn.submitBufferedLocked()
	if next := conn.delayNext; next > 0 {
		conn.delayNext = 0
		if setErr := conn.delay.set(next); err == nil {
			err = conn.handleEncodeError(setErr, "flush")
		}
	}
	return err
}

// submitBufferedLocked detaches and encodes the pending batch, then retains its slice for reuse. The caller
// holds encMu; sendMu is released during encoding so buffered writers can keep appending.
func (conn *Conn) submitBufferedLocked() error {
	conn.sendMu.Lock()
	if len(conn.bufferedSend) == 0 {
		conn.sendMu.Unlock()
		return conn.handleEncodeError(conn.delay.failure(), "flush")
	}

	// Detach the current buffer and swap in the spare so writers can keep appending while we encode,
	// without reallocating bufferedSend.
	toSend := conn.bufferedSend
	observers := conn.bufferedObservers
	conn.bufferedObservers = nil
	conn.bufferedSend = conn.bufferedSendSpare[:0]
	conn.bufferedSendSpare = nil
	conn.sendMu.Unlock()

	encodeErr := conn.encodeBatch(toSend, observers, "flush")

	// Clear out toSend so that re-using the slice after resetting its length to 0 doesn't keep references
	// to packet payloads alive, causing an 'invisible' memory leak.
	for i := range toSend {
		toSend[i] = nil
	}

	conn.sendMu.Lock()
	conn.bufferedSendSpare = toSend[:0]
	conn.sendMu.Unlock()
	return encodeErr
}

// encodeBatch submits packets with their captured completions, allowing the encoder to split them into
// transport batches. The caller holds encMu so the completion indices belong to this submission alone.
// Empty submissions have nothing to complete.
func (conn *Conn) encodeBatch(batch [][]byte, observers []packetCompletion, op string) error {
	if len(batch) == 0 {
		return nil
	}
	if len(observers) != 0 {
		conn.delay.setObservers(observers)
		defer conn.delay.setObservers(nil)
	}
	return conn.handleEncodeError(conn.enc.Encode(batch), op)
}

// handleEncodeError classifies an encoder error according to the connection state. Abort cancels the
// connection context before closing the transport, so transport-specific errors caused by that close are
// ordinary shutdown errors. Other errors are returned to the caller so it can close the connection cleanly.
func (conn *Conn) handleEncodeError(err error, op string) error {
	if err == nil {
		return nil
	}
	if conn.ctx.Err() != nil {
		return conn.closeErr(op)
	}
	return conn.wrap(err, op)
}

// Close closes the Conn and its underlying connection. Before closing, it also calls Flush() so that any
// packets currently pending are sent out.
func (conn *Conn) Close() error {
	return conn.close(net.ErrClosed)
}

// Abort immediately cancels the Conn context and closes its raw transport without flushing buffered packets.
// It is safe to call concurrently with Close and may be used to unblock a Close waiting on a backpressured peer.
func (conn *Conn) Abort() error {
	return conn.abort(net.ErrClosed)
}

// LocalAddr returns the local address of the underlying connection.
func (conn *Conn) LocalAddr() net.Addr {
	return conn.conn.LocalAddr()
}

// RemoteAddr returns the remote address of the underlying connection.
func (conn *Conn) RemoteAddr() net.Addr {
	return conn.conn.RemoteAddr()
}

// SetDeadline sets the read and write deadline of the connection. It is equivalent to calling SetReadDeadline
// and SetWriteDeadline at the same time.
func (conn *Conn) SetDeadline(t time.Time) error {
	return conn.SetReadDeadline(t)
}

// SetReadDeadline sets the read deadline of the Conn to the time passed. The time must be after time.Now().
// Passing an empty time.Time to the method (time.Time{}) results in the read deadline being cleared.
func (conn *Conn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		conn.readDeadline = make(chan time.Time)
	} else if t.Before(time.Now()) {
		panic(fmt.Errorf("error setting read deadline: time passed is before time.Now()"))
	} else {
		conn.readDeadline = time.After(time.Until(t))
	}
	return nil
}

// SetWriteDeadline is a stub function to implement net.Conn. It has no functionality.
func (conn *Conn) SetWriteDeadline(time.Time) error {
	return nil
}

// Latency returns a rolling average of latency between the sending and the receiving end of the connection.
// The latency returned is updated continuously and is half the round trip time (RTT).
func (conn *Conn) Latency() time.Duration {
	if c, ok := conn.conn.(interface {
		Latency() time.Duration
	}); ok {
		return c.Latency()
	}
	panic(fmt.Sprintf("connection type %T has no Latency() time.Duration method", conn.conn))
}

// Cork asks the transport to hold the batches written until Uncork, so a burst of them can share network
// packets. Each batch stays a separate batch. It does nothing on a transport that cannot cork.
func (conn *Conn) Cork() {
	if c, ok := conn.conn.(corker); ok {
		c.Cork()
	}
}

// Uncork sends the batches the transport held since Cork.
func (conn *Conn) Uncork() {
	if c, ok := conn.conn.(corker); ok {
		c.Uncork()
	}
}

// corker is a transport that can hold writes back so consecutive ones share network packets.
type corker interface {
	Cork()
	Uncork()
}

// ClientCacheEnabled checks if the connection has the client blob cache enabled. If true, the server may send
// blobs to the client to reduce network transmission, but if false, the client does not support it, and the
// server must send chunks as usual.
func (conn *Conn) ClientCacheEnabled() bool {
	return conn.cacheEnabled
}

// ChunkRadius returns the initial chunk radius of the connection. For connections obtained through a
// Listener, this is the radius that the client requested. For connections obtained through a Dialer, this
// is the radius that the server approved upon.
func (conn *Conn) ChunkRadius() int {
	return int(conn.GameData().ChunkRadius)
}

// SetGameData sets the game data GameData returns and that decodes item stacks, for callers that own the
// game data under HandoffAfterLogin.
func (conn *Conn) SetGameData(data GameData) {
	conn.gameDataMu.Lock()
	conn.gameData = data
	conn.gameDataMu.Unlock()
	conn.observeShield(data.Items)
}

// Context returns the connection's context. The context is canceled when the connection is closed,
// allowing for cancellation of operations that are tied to the lifecycle of the connection.
func (conn *Conn) Context() context.Context {
	return conn.ctx
}

// Disconnect disconnects the connection by first sending a disconnect packet with the message passed, and
// closing the connection after. If the message passed is empty, the client will be immediately sent to the
// server list instead of a disconnect screen.
func (conn *Conn) Disconnect(message string) error {
	return conn.DisconnectPacket(packet.Disconnect{
		HideDisconnectionScreen: message == "",
		Message:                 message,
	})
}

// DisconnectPacket disconnects the connection by first sending pk, and closing
// the connection after.
func (conn *Conn) DisconnectPacket(pk packet.Disconnect) error {
	_ = conn.WritePacketImmediate(&pk)
	return conn.close(conn.closeErr(conn.disconnectPacketMessage(&pk)))
}

func (conn *Conn) disconnectPacketMessage(pk *packet.Disconnect) string {
	if pk.Message != "" {
		return pk.Message
	}
	if reason, ok := disconnectReasons[pk.Reason]; ok {
		return reason
	}
	conn.log.Debug("unknown disconnect reason", "reason", pk.Reason)
	return fmt.Sprintf("Unknown disconnect reason: %d", pk.Reason)
}

// takeDeferredPacket locks the deferred packets lock and takes the next packet from the list of deferred
// packets. If none was found, it returns false, and if one was found, the data and true is returned.
func (conn *Conn) takeDeferredPacket() (*packetData, bool) {
	conn.readQueueMu.Lock()
	defer conn.readQueueMu.Unlock()

	if len(conn.deferredPackets) == 0 {
		return nil, false
	}
	data := conn.deferredPackets[0]
	// Explicitly clear out the packet at offset 0. When we slice it to remove the first element, that element
	// will not be garbage collectable, because the array it's in is still referenced by the slice. Doing this
	// makes sure garbage collecting the packet is possible.
	conn.deferredPackets[0] = nil
	conn.deferredPackets = conn.deferredPackets[1:]
	return data, true
}

// takeBatch takes the next complete network batch from the read queue.
func (conn *Conn) takeBatch() ([]*packetData, bool) {
	conn.readQueueMu.Lock()
	defer conn.readQueueMu.Unlock()

	if conn.readBatchLen == 0 {
		return nil, false
	}
	batch := conn.readBatches[conn.readBatchHead]
	// Explicitly clear out the consumed batch so that it may be garbage collected, like
	// takeDeferredPacket does.
	conn.readBatches[conn.readBatchHead] = nil
	conn.readBatchHead = (conn.readBatchHead + 1) % len(conn.readBatches)
	conn.readBatchLen--
	if conn.readBatchLen == 0 {
		// Reuse the old channel's small steady-state capacity, but release a queue that grew during
		// a burst once it has been completely drained.
		if len(conn.readBatches) > batchQueueRetainedCapacity {
			conn.readBatches = make([][]*packetData, batchQueueRetainedCapacity)
		}
		conn.readBatchHead = 0
		select {
		case <-conn.batchReady:
		default:
		}
	}
	return batch, true
}

// queueBatch queues a complete network batch for ReadBatch without blocking the processing goroutine.
func (conn *Conn) queueBatch(batch []*packetData) {
	conn.readQueueMu.Lock()
	if conn.readBatchLen == len(conn.readBatches) {
		grown := make([][]*packetData, max(len(conn.readBatches)*2, batchQueueRetainedCapacity))
		copied := copy(grown, conn.readBatches[conn.readBatchHead:])
		copy(grown[copied:], conn.readBatches[:conn.readBatchHead])
		clear(conn.readBatches)
		conn.readBatches = grown
		conn.readBatchHead = 0
	}
	tail := (conn.readBatchHead + conn.readBatchLen) % len(conn.readBatches)
	conn.readBatches[tail] = batch
	conn.readBatchLen++
	select {
	case conn.batchReady <- struct{}{}:
	default:
	}
	conn.readQueueMu.Unlock()
}

// deferPacket defers a packet so that it is obtained in the next ReadPacket call. In batch-reading
// mode, the packet becomes part of the deferred batch flushed by the next flushBatch call.
func (conn *Conn) deferPacket(pk *packetData) {
	pk = pk.ensureOwned()
	if conn.batchReading {
		conn.batchDeferred = append(conn.batchDeferred, pk)
		return
	}
	conn.readQueueMu.Lock()
	conn.deferredPackets = append(conn.deferredPackets, pk)
	conn.readQueueMu.Unlock()
}

// receive receives an incoming serialised packet from the underlying connection. If the connection is not yet
// logged in, the packet is immediately handled.
func (conn *Conn) receive(data []byte) error {
	pkData, err := parseData(data, conn)
	if err != nil {
		return err
	}
	if conn.acceptPacketHeader != nil && !conn.acceptPacketHeader(*pkData.h) {
		return nil
	}
	if pkData.h.PacketID == packet.IDDisconnect {
		// We always handle disconnect packets and close the connection if one comes in. The payload is
		// snapshotted first because decoding drains it and the packet may turn out not to be a
		// Disconnect at all.
		payload := bytes.Clone(pkData.payload.Bytes())
		pks, err := pkData.decode(conn)
		if err != nil {
			return err
		}
		if disconnectPacket, ok := pks[0].(*packet.Disconnect); ok {
			// Make the packets received earlier in this batch readable before the connection closes.
			conn.flushBatch()
			disconnectMessage := conn.disconnectPacketMessage(disconnectPacket)
			_ = conn.close(conn.wrap(&DisconnectPacketError{
				Reason:                  disconnectPacket.Reason,
				HideDisconnectionScreen: disconnectPacket.HideDisconnectionScreen,
				Message:                 disconnectPacket.Message,
				FilteredMessage:         disconnectPacket.FilteredMessage,
				DisplayMessage:          disconnectMessage,
			}, "receive"))
			return nil
		}
		// The Disconnect packet is not in this connection's pool (clients do not normally send one), so
		// it decoded to something else. Restore the payload and deliver it like any other packet.
		pkData.payload = bytes.NewBuffer(payload)
	}
	switch conn.handoff {
	case HandoffAtStartGame:
		if deferred, err := conn.relayStartupPacket(pkData); deferred || err != nil {
			return err
		}
	case HandoffAfterLogin:
		if !conn.handedOff && conn.skipsHandshake(pkData.h.PacketID) {
			conn.handedOff = true
		}
		if conn.handedOff {
			return conn.forward(pkData)
		}
	}
	if conn.loggedIn && !conn.waitingForSpawn.Load() {
		if !conn.collectPacket(pkData) {
			conn.queuePacket(pkData)
		}
		return nil
	}
	return conn.handle(pkData)
}

// skipsHandshake reports whether a Dialer's login, awaiting ServerToClientHandshake, received another of the
// answers to Login it accepts: the server skipped the handshake and the packet is the first after login.
func (conn *Conn) skipsHandshake(id uint32) bool {
	expected := conn.expectedIDs.Load().([]uint32)
	return id != packet.IDServerToClientHandshake && slices.Contains(expected, packet.IDServerToClientHandshake) && slices.Contains(expected, id)
}

// forward delivers a packet received after HandoffAfterLogin's transition straight to the caller.
func (conn *Conn) forward(pkData *packetData) error {
	if err := conn.handlePassthroughCacheNegotiation(pkData); err != nil {
		return err
	}
	if pkData.h.PacketID == packet.IDClientToServerHandshake {
		return nil // the handshake was already consumed
	}
	if !conn.collectPacket(pkData) {
		select {
		case <-conn.ctx.Done():
		case conn.packets <- pkData.ensureOwned():
		}
	}
	return nil
}

// relayStartupPacket records what the Conn needs from a relayed StartGame, DimensionData, VoxelShapes or
// ItemRegistry to decode later packets, and reports whether it deferred a packet that arrived before
// StartGame. Every other relayed packet is left to the logged-in delivery, so it keeps its ordering.
func (conn *Conn) relayStartupPacket(pkData *packetData) (bool, error) {
	id := pkData.h.PacketID
	if !conn.loggedIn && id != packet.IDStartGame && id != packet.IDDimensionData && id != packet.IDVoxelShapes {
		return false, nil
	}
	switch id {
	case packet.IDStartGame, packet.IDDimensionData, packet.IDVoxelShapes, packet.IDItemRegistry:
		pks, err := pkData.probe(conn)
		if err != nil {
			return true, err
		}
		for _, pk := range pks {
			switch pk := pk.(type) {
			case *packet.StartGame:
				conn.observeStartGame(pk)
				conn.loggedIn, conn.handedOff = true, true
			case *packet.DimensionData:
				_ = conn.handleDimensionData(pk)
			case *packet.VoxelShapes:
				_ = conn.handleVoxelShapes(pk)
			case *packet.ItemRegistry:
				conn.observeItems(pk.Items)
			}
		}
	}
	if conn.loggedIn {
		return false, nil
	}
	// Keep early DimensionData and VoxelShapes beside other deferred login packets in receive order.
	conn.deferPacket(pkData)
	return true, nil
}

// observeStartGame records the world settings while preserving dimension definitions and voxel shapes
// received earlier.
func (conn *Conn) observeStartGame(pk *packet.StartGame) {
	conn.gameDataMu.Lock()
	defer conn.gameDataMu.Unlock()
	dimensions := conn.gameData.Dimensions
	voxelShapes := conn.gameData.VoxelShapes
	conn.gameData = GameDataFromStartGame(pk)
	conn.gameData.Dimensions = dimensions
	conn.gameData.VoxelShapes = voxelShapes
}

// observeItems records the item table used to decode shield item stacks.
func (conn *Conn) observeItems(items []protocol.ItemEntry) {
	conn.gameDataMu.Lock()
	conn.gameData.Items = items
	conn.gameDataMu.Unlock()
	conn.observeShield(items)
}

// observeShield records the runtime ID used when reading and writing shield item stacks.
func (conn *Conn) observeShield(items []protocol.ItemEntry) {
	if id, ok := ShieldRuntimeID(items); ok {
		conn.shieldID.Store(id)
	}
}

// ShieldRuntimeID returns the runtime ID an item registry assigns to the shield, which protocol readers
// and writers need to encode shield item stacks. ok is false when the registry has no shield.
func ShieldRuntimeID(items []protocol.ItemEntry) (id int32, ok bool) {
	for _, item := range items {
		if item.Name == "minecraft:shield" {
			id, ok = int32(item.RuntimeID), true
		}
	}
	return id, ok
}

// handlePassthroughCacheNegotiation sends the configured cache capability after login succeeds without consuming the
// raw PlayStatus packet forwarded to the caller.
func (conn *Conn) handlePassthroughCacheNegotiation(pkData *packetData) error {
	if conn.loginSuccessReceived || pkData.h.PacketID != packet.IDPlayStatus {
		return nil
	}
	if _, registered := conn.pool[packet.IDPlayStatus]; !registered {
		return nil
	}
	pks, err := pkData.probe(conn)
	if err != nil {
		return nil
	}
	for _, pk := range pks {
		if status, ok := pk.(*packet.PlayStatus); ok && status.Status == packet.PlayStatusLoginSuccess {
			return conn.handleLoginSuccess()
		}
	}
	return nil
}

// queuePacket queues a packet for ReadPacket, deferring a packet already queued (if any) so that it is
// read first. It never blocks the goroutine processing incoming packets.
func (conn *Conn) queuePacket(data *packetData) {
	data = data.ensureOwned()
	select {
	case <-conn.ctx.Done():
	case previous := <-conn.packets:
		// There was already a packet in this channel, so take it out and defer it so that it is read next.
		conn.deferPacket(previous)
	default:
	}
	select {
	case <-conn.ctx.Done():
	case conn.packets <- data:
	}
}

// collectPacket adds a packet to the network batch currently being collected and reports whether it did
// so. It returns false when batch reading is disabled and the packet must be delivered directly.
func (conn *Conn) collectPacket(data *packetData) bool {
	if !conn.batchReading {
		return false
	}
	conn.pendingBatch = append(conn.pendingBatch, data.ensureOwned())
	return true
}

// flushBatch queues the network batch currently being collected, along with any packets deferred while
// it was processed, so that ReadBatch returns them. The goroutine processing incoming packets must
// call it after each decoded batch, including when processing ends in an error. It is a no-op when
// batch reading is disabled.
func (conn *Conn) flushBatch() {
	deferred, batch := conn.batchDeferred, conn.pendingBatch
	conn.batchDeferred, conn.pendingBatch = nil, nil
	if len(deferred) == 0 && len(batch) == 0 {
		return
	}
	if len(deferred) != 0 {
		// Packets deferred during a wire batch precede the ones collected from it, so combining them
		// keeps one network batch mapped to one ReadBatch result. Deferral happens during login, before
		// the connection is delivered and read, so the FIFO remains unbounded as the old deferred list
		// was. Deferred packets stay readable after a close, matching deferredPackets in single-packet
		// mode.
		batch = append(deferred, batch...)
	} else if conn.ctx.Err() != nil {
		// The connection closed: drop collected packets, matching queuePacket dropping post-close
		// traffic in single-packet mode.
		return
	}
	conn.queueBatch(batch)
}

// handle tries to handle the incoming packetData.
func (conn *Conn) handle(pkData *packetData) error {
	for _, id := range conn.expectedIDs.Load().([]uint32) {
		if id == pkData.h.PacketID {
			// If the packet was expected, so we handle it right now.
			pks, err := pkData.decode(conn)
			if err != nil {
				return err
			}
			if !conn.loggedIn {
				if err := preLoginTransferError(pks); err != nil {
					return err
				}
			}
			return conn.handleMultiple(pks)
		}
	}
	if !conn.loggedIn {
		if _, registered := conn.pool[pkData.h.PacketID]; registered {
			probe := &packetData{
				h:       pkData.h,
				full:    pkData.full,
				payload: bytes.NewBuffer(bytes.Clone(pkData.payload.Bytes())),
			}
			pks, err := probe.decodePacket(conn)
			if err == nil {
				if err := preLoginTransferError(pks); err != nil {
					return err
				}
			}
		}
	}
	// This is not the packet we expected next in the login sequence. We push it back so that it may
	// be handled by the user.
	conn.deferPacket(pkData)
	return nil
}

// preLoginTransferError returns a TransferError if active-protocol conversion produced a Transfer packet.
func preLoginTransferError(pks []packet.Packet) error {
	for _, pk := range pks {
		if transfer, ok := pk.(*packet.Transfer); ok {
			return &TransferError{
				Address:     transfer.Address,
				Port:        transfer.Port,
				ReloadWorld: transfer.ReloadWorld,
			}
		}
	}
	return nil
}

// handleMultiple handles multiple packets and returns an error if at least one of those packets could not be handled
// successfully.
func (conn *Conn) handleMultiple(pks []packet.Packet) error {
	var err error
	for _, pk := range pks {
		if e := conn.handlePacket(pk); e != nil {
			err = fmt.Errorf("handle %T: %w", pk, e)
		}
	}
	return err
}

// handlePacket handles an incoming packet. It returns an error if any of the data found in the packet was not
// valid or if handling failed for any other reason.
func (conn *Conn) handlePacket(pk packet.Packet) error {
	defer func() {
		_ = conn.Flush()
	}()
	switch pk := pk.(type) {
	// Internal packets destined for the server.
	case *packet.RequestNetworkSettings:
		return conn.handleRequestNetworkSettings(pk)
	case *packet.Login:
		return conn.handleLogin(pk)
	case *packet.ClientToServerHandshake:
		return conn.handleClientToServerHandshake()
	case *packet.ClientCacheStatus:
		return conn.handleClientCacheStatus(pk)
	case *packet.ResourcePackClientResponse:
		return conn.handleResourcePackClientResponse(pk)
	case *packet.ResourcePackChunkRequest:
		return conn.handleResourcePackChunkRequest(pk)
	case *packet.RequestChunkRadius:
		return conn.handleRequestChunkRadius(pk)
	case *packet.SetLocalPlayerAsInitialised:
		return conn.handleSetLocalPlayerAsInitialised(pk)

	// Internal packets destined for the client.
	case *packet.NetworkSettings:
		return conn.handleNetworkSettings(pk)
	case *packet.ServerToClientHandshake:
		return conn.handleServerToClientHandshake(pk)
	case *packet.PlayStatus:
		return conn.handlePlayStatus(pk)
	case *packet.ResourcePacksInfo:
		return conn.handleResourcePacksInfo(pk)
	case *packet.ResourcePackDataInfo:
		return conn.handleResourcePackDataInfo(pk)
	case *packet.ResourcePackChunkData:
		return conn.handleResourcePackChunkData(pk)
	case *packet.ResourcePackStack:
		return conn.handleResourcePackStack(pk)
	case *packet.StartGame:
		return conn.handleStartGame(pk)
	case *packet.ItemRegistry:
		return conn.handleItemRegistry(pk)
	case *packet.ChunkRadiusUpdated:
		return conn.handleChunkRadiusUpdated(pk)
	case *packet.DimensionData:
		return conn.handleDimensionData(pk)
	case *packet.VoxelShapes:
		return conn.handleVoxelShapes(pk)
	}
	return nil
}

// handleRequestNetworkSettings handles an incoming RequestNetworkSettings packet. It returns an error if the protocol
// version is not supported, otherwise sending back a NetworkSettings packet.
func (conn *Conn) handleRequestNetworkSettings(pk *packet.RequestNetworkSettings) error {
	found := false
	for _, pro := range conn.acceptedProto {
		if pro.ID() == pk.ClientProtocol {
			conn.proto = pro
			conn.pool = pro.Packets(true)
			found = true
			break
		}
	}

	if !found && conn.acceptNewerProtocols && newerThanAccepted(conn.acceptedProto, pk.ClientProtocol) {
		// The client runs a Minecraft version this build predates. Serve it with the newest protocol
		// known: packets whose layout is unchanged in the client's version still decode correctly.
		conn.proto = newestAccepted(conn.acceptedProto)
		conn.pool = conn.proto.Packets(true)
		found = true
	}

	if !found {
		status := packet.PlayStatusLoginFailedClient
		if pk.ClientProtocol > protocol.CurrentProtocol {
			// The server is outdated in this case, so we have to change the status we send.
			status = packet.PlayStatusLoginFailedServer
		}
		// Only clients newer than every accepted protocol get the custom Disconnect: older clients
		// may predate the current Disconnect wire layout and would mis-decode it, hiding the message.
		if conn.protocolMismatchMessage != nil && newerThanAccepted(conn.acceptedProto, pk.ClientProtocol) {
			if msg := conn.protocolMismatchMessage(pk.ClientProtocol); msg != "" {
				_ = conn.WritePacket(&packet.Disconnect{Reason: packet.DisconnectReasonOutdatedServer, Message: msg})
			}
		}
		_ = conn.WritePacket(&packet.PlayStatus{Status: status})
		return fmt.Errorf("incompatible protocol version: expected %v, got %v", protocol.CurrentProtocol, pk.ClientProtocol)
	}

	if conn.compressionSelector != nil {
		if c := conn.compressionSelector(conn.proto); c != nil {
			conn.compression = c
		}
	}

	conn.expect(packet.IDLogin)
	if err := conn.WritePacket(&packet.NetworkSettings{
		CompressionThreshold: uint16(conn.compressionThreshold),
		CompressionAlgorithm: conn.compression.EncodeCompression(),
		SCTPRecoveryProfile:  packet.SCTPRecoveryProfileFast,
	}); err != nil {
		return fmt.Errorf("send NetworkSettings: %w", err)
	}
	_ = conn.Flush()
	conn.enableCompression(conn.compression, conn.compressionThreshold)
	return nil
}

// handleNetworkSettings handles an incoming NetworkSettings packet, configuring compression for future packets.
func (conn *Conn) handleNetworkSettings(pk *packet.NetworkSettings) error {
	var alg packet.Compression = packet.NopCompression
	if pk.CompressionAlgorithm != packet.CompressionAlgorithmNone {
		var ok bool
		alg, ok = packet.CompressionByID(pk.CompressionAlgorithm)
		if !ok {
			conn.log.Warn("unknown compression algorithm", "algorithm", pk.CompressionAlgorithm)
		}
	}
	conn.enableCompression(alg, int(pk.CompressionThreshold))
	conn.readyToLogin = true
	return nil
}

// enableCompression applies the negotiated envelope mode and batch size limit without resetting encryption.
func (conn *Conn) enableCompression(compression packet.Compression, threshold int) {
	disabled := compression.EncodeCompression() == packet.CompressionAlgorithmNone
	conn.encMu.Lock()
	if disabled {
		conn.enc.DisableCompression()
	} else {
		conn.enc.EnableCompression(compression, threshold)
	}
	conn.encMu.Unlock()
	// Apply the configured size limit even when compression framing is disabled.
	conn.dec.EnableCompression(compression, conn.maxDecompressedLen)
	if disabled {
		conn.dec.DisableCompression()
	}
}

// handleLogin handles an incoming login packet. It verifies and decodes the login request found in the packet
// and returns an error if it couldn't be done successfully.
func (conn *Conn) handleLogin(pk *packet.Login) error {
	var (
		err        error
		authResult login.AuthResult
	)
	conn.identityData, conn.clientData, authResult, err = login.Parse(pk.ConnectionRequest, conn.verifier)
	if err != nil {
		return fmt.Errorf("parse login request: %w", err)
	}

	// Mojang has shipped wire changes without bumping the protocol ID, so several
	// accepted protocols may share the negotiated one. Login is the first point
	// that carries the client's game version, which is what tells them apart.
	if err := conn.selectProtocolByGameVersion(); err != nil {
		_ = conn.WritePacket(&packet.PlayStatus{Status: packet.PlayStatusLoginFailedClient})
		return err
	}

	// Make sure the player is logged in with XBOX Live when necessary.
	if !authResult.XBOXLiveAuthenticated && conn.authEnabled {
		_ = conn.WritePacket(&packet.Disconnect{Message: text.Colourf("<red>You must be logged in with XBOX Live to join.</red>")})
		return fmt.Errorf("client was not authenticated to XBOX Live")
	}
	if v, ok := conn.conn.(publicKeyVerifierConn); ok {
		if err := v.VerifyPublicKey(authResult.PublicKey); err != nil {
			_ = conn.WritePacket(&packet.Disconnect{Reason: packet.DisconnectReasonNotAuthenticated})
			return fmt.Errorf("verify identity public key: %w", err)
		}
	} else if pkc, ok := conn.conn.(publicKeyConn); ok {
		if pub := pkc.PublicKey(); pub != nil && !authResult.PublicKey.Equal(pub) {
			_ = conn.WritePacket(&packet.Disconnect{Reason: packet.DisconnectReasonNotAuthenticated})
			return fmt.Errorf("identity public key mismatch: %s != %s", login.MarshalPublicKey(authResult.PublicKey), login.MarshalPublicKey(pub))
		}
	}
	if conn.allow != nil {
		if reason, ok := conn.allow(conn.RemoteAddr(), conn.identityData, conn.clientData); !ok {
			_ = conn.WritePacket(&packet.Disconnect{Reason: packet.DisconnectReasonKicked, Message: reason})
			return conn.Close()
		}
	}
	if conn.disableEncryption {
		return conn.handleClientToServerHandshake()
	}
	// The next expected packet is a response from the client to the handshake.
	conn.expect(packet.IDClientToServerHandshake)
	if err := conn.enableEncryption(authResult.PublicKey); err != nil {
		return fmt.Errorf("enable encryption: %w", err)
	}
	return nil
}

// selectProtocolByGameVersion narrows the negotiated protocol to the accepted
// one whose version is the newest that the client's game version reaches. It is
// a no-op unless several accepted protocols share the negotiated ID, and it
// leaves the negotiation alone when the client reports a version it cannot
// parse, since that value is client-controlled.
func (conn *Conn) selectProtocolByGameVersion() error {
	id := conn.proto.ID()
	var candidates []Protocol
	for _, pro := range conn.acceptedProto {
		if pro.ID() == id {
			candidates = append(candidates, pro)
		}
	}
	if len(candidates) < 2 {
		return nil
	}
	clientVer, ok := parseGameVersion(conn.clientData.GameVersion)
	if !ok {
		return nil
	}

	var best Protocol
	var bestVer [3]int
	for _, pro := range candidates {
		ver, ok := parseGameVersion(pro.Ver())
		if !ok || compareGameVersion(ver, clientVer) > 0 {
			continue
		}
		if best == nil || compareGameVersion(ver, bestVer) > 0 {
			best, bestVer = pro, ver
		}
	}
	if best == nil {
		return fmt.Errorf("incompatible game version %s for protocol %d", conn.clientData.GameVersion, id)
	}
	conn.proto = best
	conn.pool = best.Packets(true)
	return nil
}

// parseGameVersion reads the leading major.minor.patch of a game version,
// ignoring any build revision after it.
func parseGameVersion(version string) (parsed [3]int, ok bool) {
	fields := strings.SplitN(version, ".", 4)
	if len(fields) < 3 {
		return parsed, false
	}
	for i := range parsed {
		n, err := strconv.Atoi(fields[i])
		if err != nil || n < 0 {
			return parsed, false
		}
		parsed[i] = n
	}
	return parsed, true
}

// compareGameVersion orders two parsed game versions.
func compareGameVersion(a, b [3]int) int {
	for i := range a {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// publicKeyConn is implemented by underlying [net.Conn] of the Conn to provide access
// to the public key that the connection has proven possession of.
type publicKeyConn interface {
	// PublicKey returns a public key that the connection has proven possession of.
	// It may be nil if the connection did not provide an authenticated identity
	// and the underlying transport layer was configured to allow such connections.
	// When non-nil, it must be compared against [login.AuthResult.PublicKey]
	// to prevent login packet replay attacks.
	PublicKey() *ecdsa.PublicKey
}

// publicKeyVerifierConn is implemented by underlying [net.Conn] of the Conn that bind the
// connection to an identity without exposing its public key. It takes precedence over
// publicKeyConn.
type publicKeyVerifierConn interface {
	// VerifyPublicKey returns an error if the validated [login.AuthResult.PublicKey]
	// does not match the identity the connection was established for.
	VerifyPublicKey(pub *ecdsa.PublicKey) error
}

// handleClientToServerHandshake handles an incoming ClientToServerHandshake packet.
func (conn *Conn) handleClientToServerHandshake() error {
	// Mark authentication before the work that follows it, which may outlast the listener's login deadline.
	conn.authenticated.Store(true)
	conn.handshakeComplete = true
	if conn.handoff == HandoffAfterLogin {
		conn.handedOff = true
		return nil
	}
	if conn.fetchResourcePacks != nil {
		conn.packMu.Lock()
		current := slices.Clone(conn.resourcePacks)
		conn.packMu.Unlock()
		fetched := conn.fetchResourcePacks(conn.identityData, conn.clientData, current)
		for _, pack := range fetched {
			if pack == nil {
				return errors.New("fetch resource packs returned a nil pack")
			}
		}
		conn.packMu.Lock()
		conn.resourcePacks = slices.Clone(fetched)
		conn.packMu.Unlock()
	}
	conn.packMu.Lock()
	prepareResourcePackOffer := false
	if !conn.resourcePackOfferPrepared {
		conn.resourcePackOfferPrepared = true
		prepareResourcePackOffer = conn.prepareResourcePackOffer != nil
		conn.resourcePackOfferPreparing = prepareResourcePackOffer
	}
	conn.packMu.Unlock()
	if prepareResourcePackOffer {
		err := callPrepareResourcePackOffer(conn.prepareResourcePackOffer, conn.ctx, conn)
		conn.packMu.Lock()
		conn.resourcePackOfferPreparing = false
		conn.packMu.Unlock()
		if err != nil {
			return fmt.Errorf("prepare resource pack offer: %w", err)
		}
	}
	conn.packMu.Lock()
	resourcePacks := slices.Clone(conn.resourcePacks)
	var resourcePackOffer *ResourcePackOfferSnapshot
	if conn.resourcePackOffer != nil {
		snapshot := *conn.resourcePackOffer
		resourcePackOffer = &snapshot
	}
	var resourcePackStackEntries []ResourcePackStackEntry
	if conn.resourcePackStack != nil {
		resourcePackStackEntries = conn.resourcePackStack.Entries()
	}
	texturePacksRequired := conn.texturePacksRequired
	conn.packMu.Unlock()
	// The next expected packet is a resource pack client response. Preparation happens before LoginSuccess so
	// an error cannot expose a partial offer to the peer.
	conn.expect(packet.IDResourcePackClientResponse, packet.IDClientCacheStatus)
	if err := conn.WritePacket(&packet.PlayStatus{Status: packet.PlayStatusLoginSuccess}); err != nil {
		return fmt.Errorf("send PlayStatus (Status=LoginSuccess): %w", err)
	}

	var pk *packet.ResourcePacksInfo
	if resourcePackOffer != nil {
		pk = resourcePackOffer.packet()
	} else {
		pk = &packet.ResourcePacksInfo{
			TexturePackRequired:        texturePacksRequired,
			ForceDisableVibrantVisuals: conn.forceDisableVibrantVisuals,
			WorldTemplateUUID:          conn.resourcePackWorldTemplateUUID,
			WorldTemplateVersion:       conn.resourcePackWorldTemplateVersion,
		}
		for _, pack := range resourcePacks {
			texturePack := protocol.TexturePackInfo{
				UUID:        pack.UUID(),
				Version:     pack.Version(),
				Size:        uint64(pack.Size()),
				DownloadURL: pack.DownloadURL(),
			}
			for _, entry := range resourcePackStackEntries {
				if entry.pack != nil && pack.SameIdentity(entry.UUID(), entry.Version()) {
					texturePack.SubPackName = entry.SubPackName()
					break
				}
			}
			if pack.Encrypted() {
				texturePack.ContentKey = pack.ContentKey()
				texturePack.ContentIdentity = pack.Manifest().Header.UUID.String()
			}
			pk.TexturePacks = append(pk.TexturePacks, texturePack)
		}
	}
	// Finally we send the packet after the play status.
	if err := conn.WritePacket(pk); err != nil {
		return fmt.Errorf("send ResourcePacksInfo: %w", err)
	}
	return nil
}

// callPrepareResourcePackOffer contains panics from application code so that a bad hook only terminates the
// connection being prepared, rather than the Listener goroutine running it. The recovered value's type is
// included instead of its value so an unbounded or panicking String method cannot escape this boundary.
func callPrepareResourcePackOffer(hook func(context.Context, *Conn) error, ctx context.Context, conn *Conn) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("hook panicked with %T", recovered)
		}
	}()
	return hook(ctx, conn)
}

// saltClaims holds the claims for the salt sent by the server in the ServerToClientHandshake packet.
type saltClaims struct {
	Salt string `json:"salt"`
}

// handleServerToClientHandshake handles an incoming ServerToClientHandshake packet. It initialises encryption
// on the client side of the connection, using the hash and the public key from the server exposed in the
// packet.
func (conn *Conn) handleServerToClientHandshake(pk *packet.ServerToClientHandshake) error {
	tok, err := jwt.ParseSigned(string(pk.JWT), []jose.SignatureAlgorithm{jose.ES384})
	if err != nil {
		return fmt.Errorf("parse server token: %w", err)
	}
	raw := tok.Headers[0].ExtraHeaders["x5u"]
	kStr, _ := raw.(string)

	pub := new(ecdsa.PublicKey)
	if err := login.ParsePublicKey(kStr, pub); err != nil {
		return fmt.Errorf("parse server public key: %w", err)
	}

	var c saltClaims
	if err := tok.Claims(pub, &c); err != nil {
		return fmt.Errorf("verify claims: %w", err)
	}
	c.Salt = strings.TrimRight(c.Salt, "=")
	salt, err := base64.RawStdEncoding.DecodeString(c.Salt)
	if err != nil {
		return fmt.Errorf("decode ServerToClientHandshake salt: %w", err)
	}

	if !conn.disableEncryption {
		keyBytes, err := conn.encryptionKey(salt, pub)
		if err != nil {
			return fmt.Errorf("derive encryption key: %w", err)
		}

		// Finally we enable encryption for the enc and dec using the secret pubKey bytes we produced.
		conn.encMu.Lock()
		conn.enc.EnableEncryption(keyBytes)
		conn.encMu.Unlock()
		conn.dec.EnableEncryption(keyBytes)
	}

	// We write a ClientToServerHandshake packet (which has no payload) as a response.
	_ = conn.WritePacket(&packet.ClientToServerHandshake{})
	conn.handshakeComplete = true
	if conn.handoff == HandoffAfterLogin {
		conn.handedOff = true
	}
	return nil
}

// handleClientCacheStatus handles a ClientCacheStatus packet sent by the client. It specifies if the client
// has support for the client blob cache.
func (conn *Conn) handleClientCacheStatus(pk *packet.ClientCacheStatus) error {
	conn.cacheEnabled = pk.Enabled
	if conn.handshakeComplete && !conn.loggedIn && len(conn.resourcePacks) == 0 {
		return conn.handleResourcePackClientResponse(&packet.ResourcePackClientResponse{Response: packet.PackResponseAllPacksDownloaded})
	}
	return nil
}

// handleResourcePacksInfo handles a ResourcePacksInfo packet sent by the server. The client responds by
// sending the packs it needs downloaded.
func (conn *Conn) handleResourcePacksInfo(pk *packet.ResourcePacksInfo) error {
	offer := newResourcePackOfferSnapshot(pk, nil)
	conn.packMu.Lock()
	conn.resourcePackOffer = &offer
	conn.resourcePackStack = nil
	conn.texturePacksRequired = pk.TexturePackRequired
	conn.packMu.Unlock()
	// First create a new resource pack queue with the information in the packet so we can download them
	// properly later.
	totalPacks := len(pk.TexturePacks)
	conn.packQueue = &resourcePackQueue{
		packAmount:       totalPacks,
		downloadingPacks: make(map[string]*downloadingPack),
		awaitingPacks:    make(map[string]*downloadingPack),
	}
	packsToDownload := make([]string, 0, totalPacks)

	for index, pack := range pk.TexturePacks {
		id := pack.UUID.String()
		// Like the vanilla client, the transfer is keyed by UUID and parsed version: a server may require
		// one pack UUID at several versions, and "1.0" is requested as "1.0.0".
		downloadID := resourcePackDownloadID(id, resource.CanonicalVersion(pack.Version))
		if _, ok := conn.packQueue.downloadingPacks[downloadID]; ok {
			conn.log.Warn("handle ResourcePacksInfo: duplicate texture pack", "UUID", pack.UUID, "version", pack.Version)
			conn.packQueue.packAmount--
			continue
		}
		if conn.downloadResourcePack != nil && !conn.downloadResourcePack(uuid.MustParse(id), pack.Version, index, totalPacks) {
			conn.ignoredResourcePacks = append(conn.ignoredResourcePacks, exemptedResourcePack{
				uuid:    id,
				version: pack.Version,
			})
			conn.packQueue.packAmount--
			continue
		}

		cacheKey := ResourcePackCacheKey{
			UUID:    pack.UUID,
			Version: pack.Version,
			Size:    pack.Size,
		}
		if conn.resourcePackCache != nil {
			cachedPack, err := conn.resourcePackCache.Load(conn.ctx, cacheKey)
			switch {
			case err != nil:
				conn.log.Warn("handle ResourcePacksInfo: failed to load resource pack from cache", "UUID", pack.UUID, "version", pack.Version, "err", err)
			case cachedPack != nil && !cacheKey.Matches(cachedPack):
				conn.log.Warn("handle ResourcePacksInfo: cached resource pack did not match advertised pack", "UUID", pack.UUID, "version", pack.Version, "cached_UUID", cachedPack.UUID(), "cached_version", cachedPack.Version(), "cached_size", cachedPack.Size())
			case cachedPack != nil:
				conn.resourcePacks = append(conn.resourcePacks, cachedPack.WithContentKey(pack.ContentKey))
				conn.packQueue.packAmount--
				conn.reportResourcePack(ResourcePackEvent{Kind: ResourcePackFinished, Source: ResourcePackSourceCache, UUID: pack.UUID, Version: pack.Version, Size: uint64(max(cachedPack.Size(), 0))})
				continue
			}
		}

		// Try to use the Download URL if set
		if pack.DownloadURL != "" {
			event := ResourcePackEvent{Source: ResourcePackSourceURL, UUID: pack.UUID, Version: pack.Version}
			conn.reportResourcePack(event.with(ResourcePackStarted, pack.Size, nil))
			newPack, err := resource.ReadURLWithProgress(conn.ctx, conn.packHTTPClient(), pack.DownloadURL, pack.Size, func(n int) {
				conn.reportResourcePack(event.with(ResourcePackReceived, uint64(n), nil))
			})
			if err == nil && (newPack.UUID() != pack.UUID || !resource.SameVersion(newPack.Version(), pack.Version)) {
				err = fmt.Errorf("downloaded pack %v_%v does not match the advertised pack", newPack.UUID(), newPack.Version())
			}
			if err != nil {
				conn.log.Warn("handle ResourcePacksInfo: failed to download pack from URL", "UUID", pack.UUID, "version", pack.Version, "download_url", pack.DownloadURL, "err", err)
				conn.reportResourcePack(event.with(ResourcePackFailed, 0, err))
			} else {
				newPack = newPack.WithContentKey(pack.ContentKey)
				conn.resourcePacks = append(conn.resourcePacks, newPack)
				conn.storeResourcePack(cacheKey, newPack)
				conn.packQueue.packAmount--
				conn.reportResourcePack(event.with(ResourcePackFinished, 0, nil))
				continue
			}
		}

		packsToDownload = append(packsToDownload, downloadID)
		conn.packQueue.downloadingPacks[downloadID] = &downloadingPack{
			size:       pack.Size,
			buf:        new(bytes.Buffer), // Payload storage grows only as chunks arrive.
			contentKey: pack.ContentKey,
			cacheKey:   cacheKey,
		}
	}

	if len(packsToDownload) != 0 {
		conn.expect(packet.IDResourcePackDataInfo, packet.IDResourcePackChunkData, packet.IDStartGame, packet.IDPlayStatus)
		_ = conn.WritePacket(&packet.ResourcePackClientResponse{
			Response:        packet.PackResponseSendPacks,
			PacksToDownload: packsToDownload,
		})
		return nil
	}
	conn.expect(packet.IDResourcePackStack, packet.IDStartGame, packet.IDPlayStatus)

	_ = conn.WritePacket(&packet.ResourcePackClientResponse{Response: packet.PackResponseAllPacksDownloaded})
	return nil
}

// packHTTPClient returns the client for URL pack downloads.
func (conn *Conn) packHTTPClient() *http.Client {
	if conn.httpClient != nil {
		return conn.httpClient
	}
	return http.DefaultClient
}

// reportResourcePack passes event to the Dialer's ResourcePackProgress, if any.
func (conn *Conn) reportResourcePack(event ResourcePackEvent) {
	if conn.resourcePackProgress == nil {
		return
	}
	conn.resourcePackProgressMu.Lock()
	defer conn.resourcePackProgressMu.Unlock()
	conn.resourcePackProgress(event)
}

// with returns the next progress event for the same resource pack.
func (event ResourcePackEvent) with(kind ResourcePackEventKind, size uint64, err error) ResourcePackEvent {
	event.Kind, event.Size, event.Err = kind, size, err
	return event
}

// awaitPackStores waits for chunked downloads to reach the ResourcePackCache. They store after the
// completion response so the write overlaps the rest of the login, but must finish before Close can cancel it.
func (conn *Conn) awaitPackStores(ctx context.Context) error {
	if conn.resourcePackCache == nil {
		return nil
	}
	stored := make(chan struct{})
	go func() {
		conn.packStores.Wait()
		close(stored)
	}()
	select {
	case <-stored:
		return nil
	case <-ctx.Done():
		return conn.wrap(context.Cause(ctx), "dial")
	case <-conn.ctx.Done():
		return conn.closeErr("dial")
	}
}

// storeResourcePack stores a downloaded pack in the Conn's ResourcePackCache, if any.
func (conn *Conn) storeResourcePack(key ResourcePackCacheKey, pack *resource.Pack) {
	if conn.resourcePackCache == nil || !key.Matches(pack) {
		// A pack that does not match its own key would never be returned as a hit on a later login.
		return
	}
	if err := conn.resourcePackCache.Store(conn.ctx, key, pack); err != nil {
		conn.log.Warn("failed to store resource pack in cache", "UUID", pack.UUID(), "version", pack.Version(), "err", err)
	}
}

// handleResourcePackStack handles a ResourcePackStack packet sent by the server. The stack defines the order
// that resource packs are applied in.
func (conn *Conn) handleResourcePackStack(pk *packet.ResourcePackStack) error {
	conn.packMu.Lock()
	stackRequired := pk.TexturePackRequired
	for _, stackPack := range pk.TexturePacks {
		var matched *resource.Pack
		for _, downloaded := range conn.resourcePacks {
			if downloaded.SameIdentity(stackPack.UUID, stackPack.Version) {
				matched = downloaded
				break
			}
		}
		if matched != nil {
			continue
		}
		available := false
		for _, exempted := range exemptedPacks {
			if exempted.matches(stackPack.UUID, stackPack.Version) {
				available = true
				break
			}
		}
		if !available {
			for _, ignored := range conn.ignoredResourcePacks {
				if ignored.matches(stackPack.UUID, stackPack.Version) {
					available = true
					break
				}
			}
		}
		if !available && stackRequired {
			conn.packMu.Unlock()
			return fmt.Errorf("texture pack (UUID=%v, version=%v) not downloaded", stackPack.UUID, stackPack.Version)
		}
	}
	required := conn.texturePacksRequired || stackRequired
	conn.texturePacksRequired = required
	snapshot := newResourcePackStackSnapshot(pk, conn.resourcePacks)
	conn.resourcePackStack = &snapshot
	conn.packMu.Unlock()
	conn.expect(packet.IDDimensionData, packet.IDVoxelShapes, packet.IDStartGame)
	_ = conn.WritePacket(&packet.ResourcePackClientResponse{Response: packet.PackResponseCompleted})
	return nil
}

// handleResourcePackClientResponse handles an incoming resource pack client response packet. The packet is
// handled differently depending on the response.
func (conn *Conn) handleResourcePackClientResponse(pk *packet.ResourcePackClientResponse) error {
	switch pk.Response {
	case packet.PackResponseRefused:
		// Even though this response is never sent, we handle it appropriately in case it is changed to work
		// correctly again.
		return conn.close(conn.closeErr("resource pack refused"))
	case packet.PackResponseSendPacks:
		packs := pk.PacksToDownload
		if len(packs) == 0 {
			break
		}
		conn.packQueue = &resourcePackQueue{
			packs:     conn.resourcePacks,
			chunkSize: conn.resourcePackDelivery.ChunkSize,
		}
		if err := conn.packQueue.Request(packs); err != nil {
			return fmt.Errorf("lookup resource packs by UUID: %w", err)
		}
		// Proceed with the first resource pack download. We run all downloads in sequence rather than in
		// parallel, as it's less prone to packet loss.
		if err := conn.nextResourcePackDownload(); err != nil {
			return err
		}
	case packet.PackResponseAllPacksDownloaded:
		conn.packMu.Lock()
		pk := &packet.ResourcePackStack{
			TexturePackRequired: conn.texturePacksRequired,
			BaseGameVersion:     "*",
		}
		if conn.resourcePackStack != nil {
			pk = conn.resourcePackStack.packet()
		} else {
			for _, pack := range conn.resourcePacks {
				pk.TexturePacks = append(pk.TexturePacks, protocol.StackResourcePack{UUID: pack.UUID().String(), Version: pack.Version()})
			}
			if !conn.disableEducationPacks {
				for _, exempted := range exemptedPacks {
					pk.TexturePacks = append(pk.TexturePacks, protocol.StackResourcePack{UUID: exempted.uuid, Version: exempted.version})
				}
			}
		}
		conn.packMu.Unlock()
		if err := conn.WritePacket(pk); err != nil {
			return fmt.Errorf("send ResourcePackStack: %w", err)
		}
	case packet.PackResponseCompleted:
		conn.loggedIn = true
	default:
		return fmt.Errorf("unknown ResourcePackClientResponse response type %v", pk.Response)
	}
	return nil
}

// startGame sends a StartGame packet using the game data of the connection.
func (conn *Conn) startGame() error {
	// The client may answer before the packets below are all written, so expect its replies first.
	conn.expect(packet.IDRequestChunkRadius, packet.IDSetLocalPlayerAsInitialised)
	data := conn.GameData()
	if len(data.Dimensions) > 0 {
		if err := conn.WritePacket(&packet.DimensionData{Definitions: data.Dimensions}); err != nil {
			return err
		}
	}
	if err := conn.WritePacket(&packet.JigsawStructureData{
		StructureData: map[string]any{
			"processors":     make([]map[string]any, 0),
			"template_pools": make([]map[string]any, 0),
			"jigsaws":        make([]map[string]any, 0),
			"structure_sets": make([]map[string]any, 0),
		},
	}); err != nil {
		return err
	}
	if err := conn.WritePacket(&packet.VoxelShapes{
		Shapes:           data.VoxelShapes.Shapes,
		NameMap:          data.VoxelShapes.NameMap,
		CustomShapeCount: data.VoxelShapes.CustomShapeCount,
	}); err != nil {
		return err
	}
	pk := StartGameFromGameData(data)
	pk.AchievementsDisabled = true
	pk.Generator = 1
	pk.EducationFeaturesEnabled = true
	pk.MultiPlayerGame = true
	pk.MultiPlayerCorrelationID = cmp.Or(data.MultiPlayerCorrelationID, uuid.Must(uuid.NewRandom()).String())
	pk.CommandsEnabled = true
	pk.LANBroadcastEnabled = true
	pk.GameVersion = protocol.CurrentVersion
	if err := conn.WritePacket(pk); err != nil {
		return err
	}
	if err := conn.WritePacket(&packet.ItemRegistry{Items: data.Items}); err != nil {
		return err
	}
	if err := conn.Flush(); err != nil {
		return err
	}
	return nil
}

// nextResourcePackDownload moves to the next resource pack to download and sends a resource pack data info
// packet with information about it.
func (conn *Conn) nextResourcePackDownload() error {
	pk, ok, err := conn.packQueue.NextPack()
	if err != nil {
		return fmt.Errorf("prepare ResourcePackDataInfo: %w", err)
	}
	if !ok {
		return fmt.Errorf("no resource packs to download")
	}
	if err := conn.WritePacket(pk); err != nil {
		return fmt.Errorf("send ResourcePackDataInfo: %w", err)
	}
	// Set the next expected packet to ResourcePackChunkRequest packets.
	conn.expect(packet.IDResourcePackChunkRequest)
	return nil
}

// handleResourcePackDataInfo handles a resource pack data info packet, which initiates the downloading of the
// pack by the client.
func (conn *Conn) handleResourcePackDataInfo(pk *packet.ResourcePackDataInfo) error {
	// ResourcePackChunkRequest repeats the pack ID this packet names. The transfer stays tracked under the ID
	// it was requested as, so ChunkData naming either spelling reaches it.
	id := pk.UUID
	key, pack, ok := lookupTransfer(conn.packQueue.downloadingPacks, id)
	conn.packMu.Lock()
	_, _, awaiting := lookupTransfer(conn.packQueue.awaitingPacks, id)
	conn.packMu.Unlock()
	if !ok || awaiting {
		// We either already downloaded the pack or we got sent an invalid UUID, that did not match any pack
		// sent in the ResourcePacksInfo packet.
		return fmt.Errorf("handle ResourcePackDataInfo: unknown pack (UUID=%v)", id)
	}
	if pack.size != pk.Size {
		// Size mismatch: The ResourcePacksInfo packet had a size for the pack that did not match with the
		// size sent here.
		conn.log.Warn("handle ResourcePackDataInfo: pack had a different size in ResourcePacksInfo than in ResourcePackDataInfo", "UUID", id, "packs_info_size", pack.size, "data_info_size", pk.Size)
		pack.size = pk.Size
	}

	window, err := NewResourcePackChunkWindow(pk.Size, pk.DataChunkSize, conn.resourcePackDownload)
	if err != nil {
		return fmt.Errorf("handle ResourcePackDataInfo: %w", err)
	}
	delete(conn.packQueue.downloadingPacks, key)
	pack.chunkCount = window.ChunkCount()
	pack.window = window
	pack.newFrag = make(chan resourcePackChunk, window.Capacity())
	conn.packMu.Lock()
	conn.packQueue.awaitingPacks[key] = pack
	conn.packMu.Unlock()
	pack.event = ResourcePackEvent{Source: ResourcePackSourceChunks, UUID: pack.cacheKey.UUID, Version: pack.cacheKey.Version}
	conn.reportResourcePack(pack.event.with(ResourcePackStarted, pack.size, nil))

	idCopy := pk.UUID
	conn.packStores.Add(1)
	go func() {
		defer conn.packStores.Done()
		finished := false
		defer func() {
			if !finished {
				conn.reportResourcePack(pack.event.with(ResourcePackFailed, 0, cmp.Or(context.Cause(conn.ctx), net.ErrClosed)))
			}
		}()
		fragments := make(map[uint32][]byte)
		nextWrite := uint32(0)
		fillWindow := func() error {
			requests := pack.window.Requests()
			for _, index := range requests {
				if err := conn.WritePacket(&packet.ResourcePackChunkRequest{UUID: idCopy, ChunkIndex: int32(index)}); err != nil {
					return fmt.Errorf("request chunk %d: %w", index, err)
				}
			}
			if len(requests) != 0 {
				return conn.Flush()
			}
			return nil
		}

		if err := fillWindow(); err != nil {
			// The transport already refused a write, so abort rather than let the cleanup flush block on it.
			_ = conn.abort(fmt.Errorf("download resource pack %v: %w", id, err))
			return
		}
		for nextWrite < pack.chunkCount {
			select {
			case <-conn.ctx.Done():
				return
			case frag := <-pack.newFrag:
				conn.reportResourcePack(pack.event.with(ResourcePackReceived, uint64(len(frag.data)), nil))
				if err := pack.window.Consumed(frag.index); err != nil {
					_ = conn.abort(err)
					return
				}
				fragments[frag.index] = frag.data
				// Write the contiguous prefix in index order.
				for data, ok := fragments[nextWrite]; ok; data, ok = fragments[nextWrite] {
					_, _ = pack.buf.Write(data)
					delete(fragments, nextWrite)
					nextWrite++
				}
				if err := fillWindow(); err != nil {
					_ = conn.abort(fmt.Errorf("download resource pack %v: %w", id, err))
					return
				}
			}
		}
		if pack.buf.Len() != int(pack.size) {
			_ = conn.close(fmt.Errorf("download resource pack %v: incorrect size: expected %v, got %v", id, pack.size, pack.buf.Len()))
			return
		}
		// First parse the resource pack from the total byte buffer we obtained.
		newPack, err := resource.Read(pack.buf)
		if err != nil {
			_ = conn.close(fmt.Errorf("download resource pack %v: parse: %w", id, err))
			return
		}
		newPack = newPack.WithContentKey(pack.contentKey)
		conn.packMu.Lock()
		delete(conn.packQueue.awaitingPacks, key)
		conn.packQueue.packAmount--
		// Finally we add the resource to the resource packs slice.
		conn.resourcePacks = append(conn.resourcePacks, newPack)
		packAmount := conn.packQueue.packAmount
		conn.packMu.Unlock()

		if packAmount == 0 {
			conn.expect(packet.IDResourcePackStack, packet.IDPlayStatus)
			if err := conn.WritePacket(&packet.ResourcePackClientResponse{Response: packet.PackResponseAllPacksDownloaded}); err != nil {
				_ = conn.abort(fmt.Errorf("download resource pack %v: send completion: %w", id, err))
				return
			}
			if err := conn.Flush(); err != nil {
				_ = conn.abort(fmt.Errorf("download resource pack %v: flush completion: %w", id, err))
				return
			}
		}
		finished = true
		conn.reportResourcePack(pack.event.with(ResourcePackFinished, 0, nil))
		conn.storeResourcePack(pack.cacheKey, newPack)
	}()
	return nil
}

// handleResourcePackChunkData handles a resource pack chunk data packet, which holds a fragment of a resource
// pack that is being downloaded.
func (conn *Conn) handleResourcePackChunkData(pk *packet.ResourcePackChunkData) error {
	conn.packMu.Lock()
	_, pack, ok := lookupTransfer(conn.packQueue.awaitingPacks, pk.UUID)
	conn.packMu.Unlock()
	if !ok {
		// We haven't received a ResourcePackDataInfo packet from the server, so we can't use this data to
		// download a resource pack.
		return fmt.Errorf("chunk data for resource pack that was not being downloaded")
	}
	if err := pack.window.Accept(pk.ChunkIndex, len(pk.Data)); err != nil {
		return err
	}

	// The data is cloned as the decoder may reuse the packet's backing array once this handler returns.
	select {
	case pack.newFrag <- resourcePackChunk{index: pk.ChunkIndex, data: bytes.Clone(pk.Data)}:
		return nil
	case <-conn.ctx.Done():
		return conn.ctx.Err()
	}
}

// handleResourcePackChunkRequest handles a resource pack chunk request, which requests a part of the resource
// pack to be downloaded.
func (conn *Conn) handleResourcePackChunkRequest(pk *packet.ResourcePackChunkRequest) error {
	current := conn.packQueue.currentPack
	chunkSize := uint64(conn.packQueue.chunkSize)
	if !matchesDownloadID(pk.UUID, current.UUID().String(), current.Version()) {
		return fmt.Errorf("expected pack %v, but got %v", resourcePackDownloadID(current.UUID().String(), current.Version()), pk.UUID)
	}
	if conn.packQueue.currentOffset != uint64(pk.ChunkIndex)*chunkSize {
		return fmt.Errorf("expected chunk index %v, but got %v", conn.packQueue.currentOffset/chunkSize, pk.ChunkIndex)
	}
	response := &packet.ResourcePackChunkData{
		UUID:       pk.UUID,
		ChunkIndex: uint32(pk.ChunkIndex),
		DataOffset: conn.packQueue.currentOffset,
		Data:       make([]byte, chunkSize),
	}
	conn.packQueue.currentOffset += chunkSize
	// We read the data directly into the response's data.
	if n, err := current.ReadAt(response.Data, int64(response.DataOffset)); err != nil {
		// If we hit an EOF, we don't need to return an error, as we've simply reached the end of the content
		// AKA the last chunk.
		if err != io.EOF {
			return fmt.Errorf("read resource pack chunk: %w", err)
		}
		response.Data = response.Data[:n]
	}
	if err := conn.WritePacket(response); err != nil {
		return fmt.Errorf("send ResourcePackChunkData: %w", err)
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("flush ResourcePackChunkData: %w", err)
	}

	lastChunk := response.DataOffset+uint64(len(response.Data)) >= uint64(current.Size())
	if lastChunk {
		if !conn.packQueue.AllDownloaded() {
			if err := conn.nextResourcePackDownload(); err != nil {
				return err
			}
		} else {
			conn.expect(packet.IDResourcePackClientResponse)
		}
	}
	return nil
}

func (conn *Conn) handleDimensionData(pk *packet.DimensionData) error {
	conn.gameDataMu.Lock()
	conn.gameData.Dimensions = pk.Definitions
	conn.gameDataMu.Unlock()
	return nil
}

var hiveRegex = regexp.MustCompile(`(?i)^([a-z]+://)?([^/:]+\.)?(hivebedrock\.network|playhive\.com)\.?(:|/|$)`)

// requestedChunkRadius is the chunk radius a client connection asks the server for after StartGame.
const requestedChunkRadius = 16

func (conn *Conn) handleVoxelShapes(pk *packet.VoxelShapes) error {
	conn.gameDataMu.Lock()
	conn.gameData.VoxelShapes = protocol.VoxelShapes{
		Shapes:           pk.Shapes,
		NameMap:          pk.NameMap,
		CustomShapeCount: pk.CustomShapeCount,
	}
	conn.gameDataMu.Unlock()
	return nil
}

// handleStartGame handles an incoming StartGame packet. It is the signal that the player has been added to a
// world, and it obtains most of its dedicated properties.
func (conn *Conn) handleStartGame(pk *packet.StartGame) error {
	if hiveRegex.MatchString(conn.clientData.ServerAddress) {
		pk.BaseGameVersion = "1.17.0" // temp fix for hive
	}

	conn.observeStartGame(pk)

	_ = conn.WritePacket(&packet.ServerBoundLoadingScreen{Type: packet.LoadingScreenTypeStart})
	_ = conn.WritePacket(&packet.RequestChunkRadius{ChunkRadius: requestedChunkRadius, MaxChunkRadius: requestedChunkRadius})
	// Like vanilla, use the requested radius until the server answers: some servers never do.
	conn.gameDataMu.Lock()
	conn.gameData.ChunkRadius = requestedChunkRadius
	conn.gameDataMu.Unlock()
	conn.waitingForSpawn.Store(true)
	conn.expect(packet.IDItemRegistry, packet.IDResourcePackStack)
	return nil
}

// StartGameFromGameData returns the StartGame packet encoding data, inverting
// GameDataFromStartGame. Fields GameData does not carry are left zero;
// TestStartGameGameDataRoundTrip keeps the two mappings in sync.
func StartGameFromGameData(data GameData) *packet.StartGame {
	return &packet.StartGame{
		Difficulty:                   data.Difficulty,
		WorldName:                    data.WorldName,
		WorldSeed:                    data.WorldSeed,
		EntityUniqueID:               data.EntityUniqueID,
		EntityRuntimeID:              data.EntityRuntimeID,
		PlayerGameMode:               data.PlayerGameMode,
		BaseGameVersion:              data.BaseGameVersion,
		LevelID:                      data.LevelID,
		PlayerPosition:               data.PlayerPosition,
		Pitch:                        data.Pitch,
		Yaw:                          data.Yaw,
		Dimension:                    data.Dimension,
		WorldSpawn:                   data.WorldSpawn,
		EditorWorldType:              data.EditorWorldType,
		CreatedInEditor:              data.CreatedInEditor,
		ExportedFromEditor:           data.ExportedFromEditor,
		PersonaDisabled:              data.PersonaDisabled,
		CustomSkinsDisabled:          data.CustomSkinsDisabled,
		EmoteChatMuted:               data.EmoteChatMuted,
		GameRules:                    data.GameRules,
		Time:                         data.Time,
		DayCycleLockTime:             data.DayCycleLockTime,
		ServerBlockStateChecksum:     data.ServerBlockStateChecksum,
		Blocks:                       data.CustomBlocks,
		PlayerMovementSettings:       data.PlayerMovementSettings,
		WorldGameMode:                data.WorldGameMode,
		Hardcore:                     data.Hardcore,
		XBLBroadcastMode:             data.XBLBroadcastMode,
		PlatformBroadcastMode:        data.PlatformBroadcastMode,
		ServerAuthoritativeInventory: data.ServerAuthoritativeInventory,
		PlayerPermissions:            data.PlayerPermissions,
		ServerChunkTickRadius:        data.ServerChunkTickRadius,
		ChatRestrictionLevel:         data.ChatRestrictionLevel,
		DisablePlayerInteractions:    data.DisablePlayerInteractions,
		ClientSideGeneration:         data.ClientSideGeneration,
		Experiments:                  data.Experiments,
		UseBlockNetworkIDHashes:      data.UseBlockNetworkIDHashes,
		PropertyData:                 data.PropertyData,
		MultiPlayerCorrelationID:     data.MultiPlayerCorrelationID,
		ServerJoinInformation: protocol.Option(protocol.ServerJoinInformation{
			ManagedChatJoinInfo: protocol.Option(protocol.ManagedChatJoinInfo{
				Enabled: data.ManagedChatEnabled,
			}),
		}),
	}
}

func GameDataFromStartGame(pk *packet.StartGame) GameData {
	joinInfo, hasJoinInfo := pk.ServerJoinInformation.Value()
	managedChat, hasManagedChat := joinInfo.ManagedChatJoinInfo.Value()
	return GameData{
		Difficulty:                   pk.Difficulty,
		WorldName:                    pk.WorldName,
		WorldSeed:                    pk.WorldSeed,
		EntityUniqueID:               pk.EntityUniqueID,
		EntityRuntimeID:              pk.EntityRuntimeID,
		PlayerGameMode:               pk.PlayerGameMode,
		BaseGameVersion:              pk.BaseGameVersion,
		LevelID:                      pk.LevelID,
		PlayerPosition:               pk.PlayerPosition,
		Pitch:                        pk.Pitch,
		Yaw:                          pk.Yaw,
		Dimension:                    pk.Dimension,
		WorldSpawn:                   pk.WorldSpawn,
		EditorWorldType:              pk.EditorWorldType,
		CreatedInEditor:              pk.CreatedInEditor,
		ExportedFromEditor:           pk.ExportedFromEditor,
		PersonaDisabled:              pk.PersonaDisabled,
		CustomSkinsDisabled:          pk.CustomSkinsDisabled,
		EmoteChatMuted:               pk.EmoteChatMuted,
		GameRules:                    pk.GameRules,
		Time:                         pk.Time,
		DayCycleLockTime:             pk.DayCycleLockTime,
		ServerBlockStateChecksum:     pk.ServerBlockStateChecksum,
		CustomBlocks:                 pk.Blocks,
		PlayerMovementSettings:       pk.PlayerMovementSettings,
		WorldGameMode:                pk.WorldGameMode,
		Hardcore:                     pk.Hardcore,
		XBLBroadcastMode:             pk.XBLBroadcastMode,
		PlatformBroadcastMode:        pk.PlatformBroadcastMode,
		ServerAuthoritativeInventory: pk.ServerAuthoritativeInventory,
		PlayerPermissions:            pk.PlayerPermissions,
		ServerChunkTickRadius:        pk.ServerChunkTickRadius,
		ChatRestrictionLevel:         pk.ChatRestrictionLevel,
		DisablePlayerInteractions:    pk.DisablePlayerInteractions,
		ClientSideGeneration:         pk.ClientSideGeneration,
		Experiments:                  pk.Experiments,
		UseBlockNetworkIDHashes:      pk.UseBlockNetworkIDHashes,
		PropertyData:                 pk.PropertyData,
		MultiPlayerCorrelationID:     pk.MultiPlayerCorrelationID,
		ManagedChatEnabled:           hasJoinInfo && hasManagedChat && managedChat.Enabled,
	}
}

// handleItemRegistry handles an incoming ItemRegistry packet. It contains the item definitions that the client
// should use, including the shield ID which is necessary for reading and writing items in the future.
func (conn *Conn) handleItemRegistry(pk *packet.ItemRegistry) error {
	conn.observeItems(pk.Items)

	// _ = conn.WritePacket(&packet.RequestChunkRadius{ChunkRadius: 16, MaxChunkRadius: 16})
	conn.expect(packet.IDChunkRadiusUpdated, packet.IDPlayStatus)
	return nil
}

// handleRequestChunkRadius handles an incoming RequestChunkRadius packet. It sets the initial chunk radius
// of the connection, and spawns the player.
func (conn *Conn) handleRequestChunkRadius(pk *packet.RequestChunkRadius) error {
	if pk.ChunkRadius < 1 {
		return fmt.Errorf("expected chunk radius of at least 1, got %v", pk.ChunkRadius)
	}
	conn.expect(packet.IDSetLocalPlayerAsInitialised)
	radius := pk.ChunkRadius
	conn.gameDataMu.Lock()
	if r := conn.gameData.ChunkRadius; r != 0 {
		radius = r
	}
	conn.gameData.ChunkRadius = pk.ChunkRadius
	conn.gameDataMu.Unlock()
	_ = conn.WritePacket(&packet.ChunkRadiusUpdated{ChunkRadius: radius})
	_ = conn.WritePacket(&packet.PlayStatus{Status: packet.PlayStatusPlayerSpawn})
	_ = conn.WritePacket(&packet.CreativeContent{})
	return nil
}

// handleChunkRadiusUpdated handles an incoming ChunkRadiusUpdated packet, which updates the initial chunk
// radius of the connection.
func (conn *Conn) handleChunkRadiusUpdated(pk *packet.ChunkRadiusUpdated) error {
	if pk.ChunkRadius < 1 {
		return fmt.Errorf("expected chunk radius of at least 1, got %v", pk.ChunkRadius)
	}
	// Some servers send ResourcePacksInfo before PlayStatus(LoginSuccess); the vanilla client accepts either
	// order, so both are expected from here on.
	conn.expect(packet.IDPlayStatus, packet.IDResourcePacksInfo)

	conn.gameDataMu.Lock()
	conn.gameData.ChunkRadius = pk.ChunkRadius
	conn.gameDataMu.Unlock()
	return nil
}

// handleSetLocalPlayerAsInitialised handles an incoming SetLocalPlayerAsInitialised packet. It is the final
// packet in the spawning sequence and it marks the point where a server sided connection is considered
// logged in.
func (conn *Conn) handleSetLocalPlayerAsInitialised(pk *packet.SetLocalPlayerAsInitialised) error {
	if want := conn.GameData().EntityRuntimeID; pk.EntityRuntimeID != want {
		return fmt.Errorf("entity runtime ID mismatch: expected %v (from StartGame), got %v", want, pk.EntityRuntimeID)
	}
	if conn.waitingForSpawn.CompareAndSwap(true, false) {
		close(conn.spawn)
	}
	return nil
}

// handlePlayStatus handles an incoming PlayStatus packet. It reacts differently depending on the status
// found in the packet.
func (conn *Conn) handlePlayStatus(pk *packet.PlayStatus) error {
	switch pk.Status {
	case packet.PlayStatusLoginSuccess:
		return conn.handleLoginSuccess()
	case packet.PlayStatusLoginFailedClient:
		_ = conn.close(conn.closeErr("client outdated"))
		return fmt.Errorf("client outdated")
	case packet.PlayStatusLoginFailedServer:
		_ = conn.close(conn.closeErr("server outdated"))
		return fmt.Errorf("server outdated")
	case packet.PlayStatusPlayerSpawn:
		// Like vanilla, PlayerSpawn alone completes the spawn, and only once StartGame has been handled.
		if conn.waitingForSpawn.CompareAndSwap(true, false) {
			conn.finaliseClientSpawn()
		}
		return nil
	case packet.PlayStatusLoginFailedInvalidTenant:
		_ = conn.close(conn.closeErr("invalid edu edition game owner"))
		return fmt.Errorf("invalid edu edition game owner")
	case packet.PlayStatusLoginFailedVanillaEdu:
		_ = conn.close(conn.closeErr("cannot join an edu edition game on vanilla"))
		return fmt.Errorf("cannot join an edu edition game on vanilla")
	case packet.PlayStatusLoginFailedEduVanilla:
		_ = conn.close(conn.closeErr("cannot join a vanilla game on edu edition"))
		return fmt.Errorf("cannot join a vanilla game on edu edition")
	case packet.PlayStatusLoginFailedServerFull:
		_ = conn.close(conn.closeErr("server full"))
		return fmt.Errorf("server full")
	case packet.PlayStatusLoginFailedEditorVanilla:
		_ = conn.close(conn.closeErr("cannot join a vanilla game on editor"))
		return fmt.Errorf("cannot join a vanilla game on editor")
	case packet.PlayStatusLoginFailedVanillaEditor:
		_ = conn.close(conn.closeErr("cannot join an editor game on vanilla"))
		return fmt.Errorf("cannot join an editor game on vanilla")
	default:
		return fmt.Errorf("unknown play status %v", pk.Status)
	}
}

// handleLoginSuccess sends the client capabilities required before resource-pack negotiation.
func (conn *Conn) handleLoginSuccess() error {
	if conn.loginSuccessReceived {
		return nil
	}
	conn.loginSuccessReceived = true
	if conn.handoff != HandoffAfterLogin || !conn.forwardClientCacheStatus {
		if err := conn.WritePacket(&packet.ClientCacheStatus{Enabled: conn.cacheEnabled}); err != nil {
			return fmt.Errorf("send ClientCacheStatus: %w", err)
		}
	}
	// ResourcePacksInfo is already expected, and may even have been handled if the server sent it first.
	return conn.Flush()
}

// finaliseClientSpawn marks a client connection as spawned and sends the last packets of the spawn sequence.
func (conn *Conn) finaliseClientSpawn() {
	close(conn.spawn)
	conn.loggedIn = true
	_ = conn.WritePacket(&packet.ServerBoundLoadingScreen{Type: packet.LoadingScreenTypeEnd})
	_ = conn.WritePacket(&packet.SetLocalPlayerAsInitialised{EntityRuntimeID: conn.GameData().EntityRuntimeID})
}

// enableEncryption enables encryption on the server side over the connection. It sends an unencrypted
// handshake packet to the client and enables encryption after that.
func (conn *Conn) enableEncryption(clientPublicKey *ecdsa.PublicKey) error {
	signer, _ := jose.NewSigner(jose.SigningKey{Key: conn.privateKey, Algorithm: jose.ES384}, &jose.SignerOptions{
		ExtraHeaders: map[jose.HeaderKey]any{"x5u": login.MarshalPublicKey(&conn.privateKey.PublicKey)},
	})
	// We produce an encoded JWT using the header and payload above, then we send the JWT in a ServerToClient-
	// Handshake packet so that the client can initialise encryption.
	serverJWT, err := jwt.Signed(signer).Claims(saltClaims{Salt: base64.RawStdEncoding.EncodeToString(conn.salt)}).Serialize()
	if err != nil {
		return fmt.Errorf("compact serialise server JWT: %w", err)
	}
	if err := conn.WritePacket(&packet.ServerToClientHandshake{JWT: []byte(serverJWT)}); err != nil {
		return fmt.Errorf("send ServerToClientHandshake: %w", err)
	}
	// Flush immediately as we'll enable encryption after this.
	_ = conn.Flush()

	if !conn.disableEncryption {
		keyBytes, err := conn.encryptionKey(conn.salt, clientPublicKey)
		if err != nil {
			return fmt.Errorf("derive encryption key: %w", err)
		}

		// Finally we enable encryption for the encoder and decoder using the secret key bytes we produced.
		conn.encMu.Lock()
		conn.enc.EnableEncryption(keyBytes)
		conn.encMu.Unlock()
		conn.dec.EnableEncryption(keyBytes)
	}

	return nil
}

// encryptionKey computes the encryption key for the connection using the salt
// and the remote connection's public key. It derives the shared secret through
// ECDH key exchange, then produces a 32-byte key by hashing the salt with the
// shared secret.
func (conn *Conn) encryptionKey(salt []byte, pub *ecdsa.PublicKey) ([32]byte, error) {
	privateKey, err := conn.privateKey.ECDH()
	if err != nil {
		return [32]byte{}, fmt.Errorf("convert private key to ECDH: %w", err)
	}
	publicKey, err := pub.ECDH()
	if err != nil {
		return [32]byte{}, fmt.Errorf("convert public key to ECDH: %w", err)
	}
	sharedSecret, err := privateKey.ECDH(publicKey)
	if err != nil {
		return [32]byte{}, fmt.Errorf("compute shared secret: %w", err)
	}
	return sha256.Sum256(append(salt, sharedSecret...)), nil
}

// newestAccepted returns the Protocol with the highest ID out of the accepted protocols passed.
func newestAccepted(accepted []Protocol) Protocol {
	newest := accepted[0]
	for _, pro := range accepted[1:] {
		if pro.ID() > newest.ID() {
			newest = pro
		}
	}
	return newest
}

// newerThanAccepted reports whether clientProtocol is newer than every accepted protocol.
func newerThanAccepted(accepted []Protocol, clientProtocol int32) bool {
	for _, pro := range accepted {
		if clientProtocol <= pro.ID() {
			return false
		}
	}
	return true
}

// expect sets the packet IDs that are next expected to arrive.
func (conn *Conn) expect(packetIDs ...uint32) {
	conn.expectedIDs.Store(packetIDs)
}

func (conn *Conn) close(cause error) error {
	conn.closeOnce.Do(func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				conn.gracefulCloseErr = errors.Join(conn.gracefulCloseErr, fmt.Errorf("panic flushing connection: %v", recovered))
			}
			conn.gracefulCloseErr = errors.Join(conn.gracefulCloseErr, conn.release(cause, true))
		}()
		conn.closeHold()
		conn.gracefulCloseErr = conn.Flush()
		if conn.ctx != nil && conn.ctx.Err() != nil {
			return
		}
		// Anything the send delay holds goes out now: the connection will not be around when it falls due.
		conn.gracefulCloseErr = errors.Join(conn.gracefulCloseErr, conn.delay.set(0))
	})
	return conn.gracefulCloseErr
}

// abort closes the Conn without flushing the packets still buffered. Flush writes to the underlying
// connection and takes conn.encMu to do it, so it blocks for as long as the peer refuses to read or
// another goroutine holds that write in progress. Callers giving up on a connection precisely because
// the peer stalled must not have that cleanup stall in turn, so they abort instead of Close.
func (conn *Conn) abort(cause error) error {
	// Closing some transports, such as NetherNet, waits for the peer to acknowledge what was written.
	// Abort one of those before release, so this also ends a Close already waiting inside release.
	if c, ok := conn.conn.(interface{ Abort() error }); ok {
		conn.cancel(cause)
		return errors.Join(c.Abort(), conn.release(cause, false))
	}
	return conn.release(cause, true)
}

// release cancels the Conn context, drops packets held by the send delay and, if closeTransport is
// set, closes the transport, once.
func (conn *Conn) release(cause error, closeTransport bool) error {
	conn.abortOnce.Do(func() {
		conn.cancel(cause)
		conn.delay.drop()
		conn.dropHeld()
		if closeTransport && conn.conn != nil {
			conn.abortErr = conn.conn.Close()
		}
	})
	return conn.abortErr
}

// cancel cancels the Conn context with cause. The first cause is kept.
func (conn *Conn) cancel(cause error) {
	if conn.cancelFunc != nil {
		conn.cancelFunc(cause)
	}
}

// closeErr returns an adequate connection closed error for the op passed. If the connection was closed
// through a Disconnect packet, the message is contained.
func (conn *Conn) closeErr(op string) error {
	select {
	case <-conn.ctx.Done():
		return conn.wrap(context.Cause(conn.ctx), op)
	default:
		return conn.wrap(net.ErrClosed, op)
	}
}
