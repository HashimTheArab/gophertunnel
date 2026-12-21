package minecraft

import (
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/sandertv/gophertunnel/minecraft/protocol/packet"
)

func TestConn_GuardedWritePublishesBeforeObservation(t *testing.T) {
	conn, ids := newSendDelayConn(t)
	if err := setPacketHold(conn, func(pk packet.Packet) PacketHoldDecision {
		if pk.ID() == 700 {
			return PacketHoldKeep
		}
		return PacketHoldRelease
	}, 10); err != nil {
		t.Fatal(err)
	}
	var events []string
	conn.SetQueueObserver(func(pk packet.Packet, held bool) func() {
		if held {
			return func() { events = append(events, "released") }
		}
		events = append(events, "queued")
		return nil
	})
	writeAll(t, conn, 700)
	conn.packetFunc = func(h packet.Header, _ []byte, _, _ net.Addr) {
		if h.PacketID != 701 {
			t.Errorf("traced refused packet %d", h.PacketID)
		}
		if len(conn.bufferedSend) != 2 {
			t.Error("trace ran before the held packet and click joined the pending batch")
		}
		events = append(events, "trace")
	}
	conn.SetWriteObserver(func(packet.Packet) func() {
		events = append(events, "write")
		return nil
	})

	if err := conn.WritePacketGuarded(testPacket(701), func(func() bool) {}); !errors.Is(err, ErrPacketNotAdmitted) {
		t.Fatalf("refused write error = %v", err)
	}
	if err := conn.WritePacketGuarded(testPacket(700), func(publish func() bool) {
		if publish() {
			t.Error("guarded write was parked")
		}
	}); !errors.Is(err, ErrPacketNotAdmitted) {
		t.Fatalf("held write error = %v", err)
	}
	if len(conn.bufferedSend) != 0 || len(conn.holds.parked) != 1 || len(events) != 0 {
		t.Fatal("refused write changed the batch, hold or observers")
	}

	if err := conn.WritePacketGuarded(testPacket(701), func(publish func() bool) {
		if !publish() || publish() {
			t.Error("publish must queue exactly once")
		}
		if len(events) != 0 {
			t.Error("observer ran inside the admission guard")
		}
		events = append(events, "admitted")
	}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"admitted", "released", "trace", "write", "queued"}; !slices.Equal(events, want) {
		t.Fatalf("observers = %v, want %v", events, want)
	}
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
	expectSent(t, ids, 700, time.Second)
	expectSent(t, ids, 701, time.Second)
}

func TestConn_GuardedWriteDoesNotWaitForQueue(t *testing.T) {
	conn, _ := newSendDelayConn(t)
	err := conn.WritePacketGuarded(testPacket(701), func(publish func() bool) {
		conn.sendMu.Lock()
		defer conn.sendMu.Unlock()
		if publish() {
			t.Error("busy queue admitted the packet")
		}
	})
	if !errors.Is(err, ErrPacketNotAdmitted) || len(conn.bufferedSend) != 0 {
		t.Fatalf("busy write error = %v, pending packets = %d", err, len(conn.bufferedSend))
	}
}
