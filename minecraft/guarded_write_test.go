package minecraft

import (
	"errors"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/sandertv/gophertunnel/minecraft/protocol"
	"github.com/sandertv/gophertunnel/minecraft/protocol/packet"
)

func guardedBlockClick() *packet.InventoryTransaction {
	return &packet.InventoryTransaction{TransactionData: &protocol.UseItemTransactionData{ActionType: protocol.UseItemActionClickBlock}}
}

func TestConn_GuardedWritePublishesBeforeObservation(t *testing.T) {
	conn, ids := newSendDelayConn(t)
	conn.proto = &DefaultProtocol
	keepClick := false
	if err := setPacketHold(conn, func(pk packet.Packet) PacketHoldDecision {
		if pk.ID() == 700 || keepClick {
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
	conn.packetFunc = func(h packet.Header, payload []byte, _, _ net.Addr) {
		if h.PacketID != packet.IDInventoryTransaction {
			t.Errorf("traced refused packet %d", h.PacketID)
		}
		if len(conn.bufferedSend) != 2 {
			t.Error("trace ran before the held packet and click joined the pending batch")
		} else if len(payload) > 0 {
			pending := conn.bufferedSend[1]
			offset := len(pending) - len(payload)
			original := pending[offset]
			payload[0] ^= 0xff
			if pending[offset] != original {
				t.Error("trace changed the admitted payload")
			}
		}
		events = append(events, "trace")
	}
	conn.SetWriteObserver(func(packet.Packet) func() {
		events = append(events, "write")
		return nil
	})

	if err := conn.WriteBlockClickGuarded(guardedBlockClick(), func(func() bool) {}); !errors.Is(err, ErrPacketNotAdmitted) {
		t.Fatalf("refused write error = %v", err)
	}
	keepClick = true
	if err := conn.WriteBlockClickGuarded(guardedBlockClick(), func(publish func() bool) {
		if publish() {
			t.Error("guarded write was parked")
		}
	}); !errors.Is(err, ErrPacketNotAdmitted) {
		t.Fatalf("held write error = %v", err)
	}
	keepClick = false
	if len(conn.bufferedSend) != 0 || len(conn.holds.parked) != 1 || len(events) != 0 {
		t.Fatal("refused write changed the batch, hold or observers")
	}

	if err := conn.WriteBlockClickGuarded(guardedBlockClick(), func(publish func() bool) {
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
	expectSent(t, ids, packet.IDInventoryTransaction, time.Second)
}

func TestConn_GuardedWriteSerializesSharedPacketMarshaling(t *testing.T) {
	conn, _ := newSendDelayConn(t)
	click := guardedBlockClick()
	var writes sync.WaitGroup
	for range 2 {
		writes.Go(func() {
			for range 20 {
				if err := conn.WriteBlockClickGuarded(click, func(func() bool) {}); !errors.Is(err, ErrPacketNotAdmitted) {
					t.Errorf("refused write error = %v", err)
				}
			}
		})
	}
	writes.Wait()
}

func TestConn_GuardedWriteDoesNotWaitForQueue(t *testing.T) {
	conn, _ := newSendDelayConn(t)
	err := conn.WriteBlockClickGuarded(guardedBlockClick(), func(publish func() bool) {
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

func TestConn_GuardedWriteNotifiesAfterAdmissionPanic(t *testing.T) {
	conn, ids := newSendDelayConn(t)
	var completed bool
	conn.SetWriteObserver(func(packet.Packet) func() {
		return func() { completed = true }
	})
	func() {
		defer func() {
			if recover() != "after publish" {
				t.Error("expected the admission panic")
			}
		}()
		_ = conn.WriteBlockClickGuarded(guardedBlockClick(), func(publish func() bool) {
			if !publish() {
				t.Error("click did not publish")
			}
			panic("after publish")
		})
	}()
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
	expectSent(t, ids, packet.IDInventoryTransaction, time.Second)
	if !completed {
		t.Fatal("accepted click lost its delivery notification")
	}
}
