package minecraft

import (
	"net"
	"testing"
	"time"

	"github.com/df-mc/go-nethernet/discovery"
)

// NetherNet LAN worlds are listed, and editor-mode worlds are omitted.
func TestLANBrowserListsNetherNetWorldsAndSkipsEditor(t *testing.T) {
	var hosts []*net.UDPAddr
	for _, data := range []discovery.ServerData{
		{ServerName: "Host", LevelName: "LAN World", GameType: 1, MaxPlayerCount: 8, ConnectionType: 4},
		{ServerName: "Editor", LevelName: "Project", EditorWorld: true, ConnectionType: 4},
	} {
		addr := freeUDPAddr(t)
		host, err := discovery.ListenConfig{}.Listen(addr.String())
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		defer host.Close()
		host.ServerData(&data)
		hosts = append(hosts, addr)
	}

	browsers := make([]*LANBrowser, len(hosts))
	for i, host := range hosts {
		b, err := LANBrowserConfig{NetherNetAddress: host}.Browse()
		if err != nil {
			t.Fatalf("Browse: %v", err)
		}
		defer b.Close()
		browsers[i] = b
	}

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		worlds := browsers[0].Worlds()
		if len(worlds) == 1 {
			if worlds[0].ServerName != "Host" || worlds[0].LevelName != "LAN World" || worlds[0].GameMode != "Creative" {
				t.Fatalf("worlds = %+v, want Host / LAN World / Creative", worlds)
			}
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if len(browsers[0].Worlds()) != 1 {
		t.Fatalf("worlds = %+v, want one NetherNet entry", browsers[0].Worlds())
	}
	// Check the editor host only once its advertisement has arrived.
	for len(browsers[1].NetherNet().Responses()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("editor host never answered")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if worlds := browsers[1].Worlds(); len(worlds) != 0 {
		t.Fatalf("editor world listed: %+v", worlds)
	}
}

// freeUDPAddr returns a loopback UDP address that was free a moment ago.
func freeUDPAddr(t *testing.T) *net.UDPAddr {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr)
}

// A NetherNet world drops out a few seconds after its host stops answering.
func TestLANBrowserExpiresSilentNetherNetWorld(t *testing.T) {
	addr := freeUDPAddr(t)
	host, err := discovery.ListenConfig{}.Listen(addr.String())
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	host.ServerData(&discovery.ServerData{ServerName: "Host", LevelName: "Gone", ConnectionType: 4})
	browser, err := LANBrowserConfig{NetherNetAddress: addr}.Browse()
	if err != nil {
		t.Fatalf("Browse: %v", err)
	}
	defer browser.Close()

	listed := func() bool {
		for _, world := range browser.Worlds() {
			if world.LevelName == "Gone" {
				return true
			}
		}
		return false
	}
	waitFor := func(want bool, within time.Duration) {
		t.Helper()
		deadline := time.Now().Add(within)
		for time.Now().Before(deadline) {
			if listed() == want {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("world listed = %t after %s, want %t", listed(), within, want)
	}
	waitFor(true, 6*time.Second)
	_ = host.Close()
	waitFor(false, 8*time.Second)
}
