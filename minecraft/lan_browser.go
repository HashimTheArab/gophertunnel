package minecraft

import (
	"cmp"
	"log/slog"
	"net"
	"slices"
	"sync"

	"github.com/df-mc/go-nethernet/discovery"
)

// LANWorld is a world found on the local network by a LANBrowser over NetherNet LAN discovery.
type LANWorld struct {
	// ServerName is the host's name, usually its player name, shown under the level name.
	ServerName string
	// LevelName is the world's name.
	LevelName string
	// Version is the game version the host advertises.
	Version string
	// Protocol is the protocol version the host advertises.
	Protocol int
	// PlayerCount and MaxPlayerCount are the current and maximum number of players.
	PlayerCount, MaxPlayerCount int
	// GameMode is the advertised default game mode, such as "Survival".
	GameMode string
	// Hardcore reports a hardcore world.
	Hardcore bool
	// NetworkID is the NetherNet network ID of the host.
	NetworkID uint64
	// ServerData is the host's full NetherNet advertisement, including its login nonce and
	// accepted authentication.
	ServerData discovery.ServerData
}

// LANBrowserConfig configures a LANBrowser.
type LANBrowserConfig struct {
	// Log receives discovery errors. If nil, slog.Default is used.
	Log *slog.Logger
	// NetherNetAddress is where NetherNet discovery requests go. If nil, the discovery
	// listener's default broadcast addresses are used.
	NetherNetAddress *net.UDPAddr
}

// LANBrowser finds worlds on the local network over NetherNet LAN discovery.
type LANBrowser struct {
	nethernet *discovery.Listener
	once      sync.Once
}

// Browse starts a LANBrowser. Close stops it.
func (conf LANBrowserConfig) Browse() (*LANBrowser, error) {
	if conf.Log == nil {
		conf.Log = slog.Default()
	}
	listener, err := discovery.ListenConfig{Log: conf.Log, BroadcastAddress: conf.NetherNetAddress}.Listen(":0")
	if err != nil {
		return nil, err
	}
	return &LANBrowser{nethernet: listener}, nil
}

// NetherNet returns the browser's NetherNet discovery listener, which signals listed NetherNet
// worlds while the browser is open.
func (b *LANBrowser) NetherNet() *discovery.Listener {
	return b.nethernet
}

// Worlds lists the NetherNet LAN worlds found. Unnamed and editor-mode worlds are left out.
func (b *LANBrowser) Worlds() []LANWorld {
	var worlds []LANWorld
	for id, data := range b.nethernet.Responses() {
		var advertisement discovery.ServerData
		if err := advertisement.UnmarshalBinary(data); err != nil || advertisement.EditorWorld {
			continue
		}
		if advertisement.ServerName == "" || advertisement.LevelName == "" {
			continue
		}
		worlds = append(worlds, LANWorld{
			ServerName:     advertisement.ServerName,
			LevelName:      advertisement.LevelName,
			Version:        advertisement.Version,
			Protocol:       int(advertisement.Protocol),
			PlayerCount:    int(advertisement.PlayerCount),
			MaxPlayerCount: int(advertisement.MaxPlayerCount),
			GameMode:       gameTypeName(int(advertisement.GameType)),
			Hardcore:       advertisement.Hardcore,
			NetworkID:      id,
			ServerData:     advertisement,
		})
	}
	// Responses arrive unordered; a stable order keeps rows from reshuffling between refreshes.
	slices.SortFunc(worlds, func(a, b LANWorld) int {
		return cmp.Or(cmp.Compare(a.ServerName, b.ServerName), cmp.Compare(a.LevelName, b.LevelName), cmp.Compare(a.NetworkID, b.NetworkID))
	})
	return worlds
}

// Close stops discovery.
func (b *LANBrowser) Close() error {
	var err error
	b.once.Do(func() {
		err = b.nethernet.Close()
	})
	return err
}
