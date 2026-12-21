package minecraft

import (
	"errors"
	"net"
	"slices"
	"sync"
	"sync/atomic"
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
	click := guardedBlockClick()
	hold := conn.NewPacketHold()
	rule := PacketHoldRule{Limit: 10, Select: func(pk packet.Packet) PacketHoldDecision {
		if pk.ID() == 700 || keepClick && pk == click {
			return PacketHoldKeep
		}
		return PacketHoldRelease
	}}
	if err := hold.Set(rule); err != nil {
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
	conn.SetWriteObserver(func(pk packet.Packet) func() {
		if pk != click {
			t.Error("observer lost the logical packet identity")
		}
		events = append(events, "write")
		return nil
	})

	if err := conn.WriteBlockClickGuarded(click, func(func() bool) {}); !errors.Is(err, ErrPacketNotAdmitted) {
		t.Fatalf("refused write error = %v", err)
	}
	keepClick = true
	if err := conn.WriteBlockClickGuarded(click, func(func() bool) {
		t.Error("a click the hold keeps reached admission")
	}); !errors.Is(err, ErrPacketNotAdmitted) {
		t.Fatalf("held write error = %v", err)
	}
	keepClick = false
	if err := hold.Set(PacketHoldRule{Limit: 10, Select: func(pk packet.Packet) PacketHoldDecision {
		pk.(*packet.InventoryTransaction).TransactionData.(*protocol.UseItemTransactionData).BlockPosition[0]++
		return PacketHoldRelease
	}}); err != nil {
		t.Fatal(err)
	}
	if err := conn.WriteBlockClickGuarded(click, func(func() bool) {
		t.Error("a click its selector changed reached admission")
	}); !errors.Is(err, ErrPacketNotAdmitted) {
		t.Fatalf("changed click error = %v", err)
	}
	click.TransactionData.(*protocol.UseItemTransactionData).BlockPosition[0]--
	if err := hold.Set(rule); err != nil {
		t.Fatal(err)
	}
	if len(conn.bufferedSend) != 0 || len(conn.holds.parked) != 1 || len(events) != 0 {
		t.Fatal("refused write changed the batch, hold or observers")
	}

	if err := conn.WriteBlockClickGuarded(click, func(publish func() bool) {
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

func TestConn_GuardedWriteCanShareAReadOnlyClick(t *testing.T) {
	first, _ := newSendDelayConn(t)
	second, _ := newSendDelayConn(t)
	click := guardedBlockClick()
	click.Actions = []protocol.InventoryAction{{}}
	var writes sync.WaitGroup
	for _, conn := range []*Conn{first, second} {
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

func TestConn_GuardedWriteWaitsForBusyQueue(t *testing.T) {
	conn, _ := newSendDelayConn(t)
	conn.sendMu.Lock()
	if !conn.SupportsGuardedBlockClicks() {
		t.Error("a busy queue hid guarded click support")
	}
	var released atomic.Bool
	started, result := make(chan struct{}), make(chan error, 1)
	go func() {
		close(started)
		result <- conn.WriteBlockClickGuarded(guardedBlockClick(), func(publish func() bool) {
			if !released.Load() {
				t.Error("admission ran while another writer held the queue")
			}
			publish()
		})
	}()
	<-started
	select {
	case err := <-result:
		t.Errorf("write returned %v without waiting for the queue", err)
	case <-time.After(20 * time.Millisecond):
	}
	released.Store(true)
	conn.sendMu.Unlock()
	if t.Failed() {
		return
	}
	if err := <-result; err != nil || len(conn.bufferedSend) != 1 {
		t.Fatalf("write error = %v, pending packets = %d", err, len(conn.bufferedSend))
	}
}

func TestConn_GuardedWriteOrdersHoldChangesAfterPublication(t *testing.T) {
	conn, _ := newSendDelayConn(t)
	hold := conn.NewPacketHold()
	keepMarker := func(pk packet.Packet) PacketHoldDecision {
		if pk.ID() == 700 {
			return PacketHoldKeep
		}
		return PacketHoldSend
	}
	if err := hold.Set(PacketHoldRule{Limit: 10, Select: keepMarker}); err != nil {
		t.Fatal(err)
	}
	writeAll(t, conn, 700)
	click := guardedBlockClick()
	changed := make(chan error, 1)
	if err := conn.WriteBlockClickGuarded(click, func(publish func() bool) {
		if conn.sendMu.TryLock() {
			conn.sendMu.Unlock()
			t.Error("a hold change can land between selection and publication")
		}
		go func() {
			changed <- hold.Set(PacketHoldRule{Limit: 1, Select: func(pk packet.Packet) PacketHoldDecision {
				if data, ok := pk.(*packet.InventoryTransaction); ok {
					data.TransactionData.(*protocol.UseItemTransactionData).BlockPosition[0]++
				}
				return PacketHoldKeep
			}})
		}()
		if !publish() {
			t.Error("click did not publish")
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-changed; err != nil {
		t.Fatal(err)
	}
	var ids []uint32
	for _, data := range conn.bufferedSend {
		ids = append(ids, rawPacketID(data))
	}
	if want := []uint32{packet.IDInventoryTransaction, 700}; !slices.Equal(ids, want) {
		t.Fatalf("pending packets = %v, want the click before the packet the new rule let go of: %v", ids, want)
	}
	if click.TransactionData.(*protocol.UseItemTransactionData).BlockPosition[0] != 0 {
		t.Fatal("the new selector changed a click that was already selected")
	}
}

func TestConn_GuardedWriteAcceptsTaggedItemBehindHold(t *testing.T) {
	conn, _ := newSendDelayConn(t)
	if err := conn.NewPacketHold().Set(PacketHoldRule{Limit: 10, Select: func(packet.Packet) PacketHoldDecision { return PacketHoldSend }}); err != nil {
		t.Fatal(err)
	}
	click := guardedBlockClick()
	stack := &click.TransactionData.(*protocol.UseItemTransactionData).HeldItem.Stack
	stack.NetworkID, stack.Count = 1, 1
	stack.NBTData = map[string]any{"a": int32(1), "b": int32(2), "c": int32(3), "d": int32(4)}
	for range 20 {
		if err := conn.WriteBlockClickGuarded(click, func(publish func() bool) { publish() }); err != nil {
			t.Fatalf("tagged item: %v", err)
		}
	}
}

func TestConn_GuardedWriteNeedsBuiltInCodec(t *testing.T) {
	conn, _ := newSendDelayConn(t)
	conn.proto = struct{ Protocol }{DefaultProtocol}
	if conn.SupportsGuardedBlockClicks() {
		t.Error("a custom converter advertised built-in guarded writes")
	}
	if err := conn.WriteBlockClickGuarded(guardedBlockClick(), func(func() bool) {
		t.Error("unsupported protocol reached admission")
	}); !errors.Is(err, ErrPacketNotAdmitted) {
		t.Errorf("unsupported protocol error = %v", err)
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
