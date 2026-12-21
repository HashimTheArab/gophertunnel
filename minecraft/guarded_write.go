package minecraft

import (
	"bytes"
	"errors"
	"net"
	"reflect"

	"github.com/sandertv/gophertunnel/minecraft/protocol"
	"github.com/sandertv/gophertunnel/minecraft/protocol/packet"
)

// PacketAdmission calls publish synchronously while its caller's operation is
// still valid. It may decline to publish. It must call publish at most once,
// never retain it, and return without calling into the connection. The packet
// queue stays locked throughout, so a lock admission takes must never be held
// by anything waiting to write to the same connection.
type PacketAdmission func(publish func() bool)

// ErrPacketNotAdmitted means a guarded packet never joined the pending batch.
// The codec, the admission function or a manual hold may refuse it.
var ErrPacketNotAdmitted = errors.New("minecraft: packet not admitted to the pending batch")

// WriteBlockClickGuarded queues a block click using the default packet codec if
// admit publishes it. Like WritePacket it waits for the packet queue, and the
// wait, hold selection and encoding all finish before admit runs. A click is
// refused if a manual hold would park it or its selector changes it. Observers
// run after admission in queue order, with detached payloads for raw observers.
// The caller must keep pk and its contents read-only until the method returns,
// including during admission and observation.
func (conn *Conn) WriteBlockClickGuarded(pk *packet.InventoryTransaction, admit PacketAdmission) error {
	if conn.ctx == nil {
		return net.ErrClosed
	}
	owned := pk.CloneBlockClick()
	if owned == nil || !conn.encodesDefaultPackets() {
		return ErrPacketNotAdmitted
	}
	conn.sendMu.Lock()
	defer conn.sendMu.Unlock()
	if conn.ctx.Err() != nil {
		return conn.closeErr("write packet")
	}
	decision, ok := conn.selectBlockClickLocked(pk)
	if !ok {
		return ErrPacketNotAdmitted
	}
	var header packet.Header
	var buf bytes.Buffer
	payloadAt := EncodePacket(&buf, &header, owned, conn.proto, conn.shieldID.Load(), nil)
	wire := buf.Bytes()

	var queued bool
	var released []parkedPacket
	defer func() {
		if !queued {
			return
		}
		observeHeldRelease(released)
		if conn.observes(header.PacketID) {
			conn.observe(header, bytes.Clone(wire[payloadAt:]), conn.LocalAddr(), conn.RemoteAddr())
		}
		conn.observeQueuedPacket(pk, &conn.bufferedObservers, len(conn.bufferedSend))
	}()
	admit(func() bool {
		if queued || conn.ctx.Err() != nil {
			return false
		}
		if decision == PacketHoldRelease {
			released = conn.queueHeldLocked()
		}
		conn.bufferedSend = append(conn.bufferedSend, wire)
		queued = true
		return true
	})
	if !queued {
		return ErrPacketNotAdmitted
	}
	return nil
}

// SupportsGuardedBlockClicks reports whether the open connection's negotiated
// codec supports guarded clicks. It never waits for the packet queue.
func (conn *Conn) SupportsGuardedBlockClicks() bool {
	return conn.ctx != nil && conn.ctx.Err() == nil && conn.encodesDefaultPackets()
}

func (conn *Conn) encodesDefaultPackets() bool {
	switch conn.proto.(type) {
	case proto, *proto, BasicProtocol, *BasicProtocol:
		return true
	default:
		return false
	}
}

// selectBlockClickLocked runs the manual hold's selector on pk, reporting false
// if the hold would park the click or its selector changed it. The caller holds
// sendMu.
func (conn *Conn) selectBlockClickLocked(pk *packet.InventoryTransaction) (PacketHoldDecision, bool) {
	hold := conn.holds.manual
	if hold == nil || hold.rule.SelectableOnly {
		return PacketHoldSend, true
	}
	before := pk.CloneBlockClick()
	data := before.TransactionData.(*protocol.UseItemTransactionData)
	data.HeldItem.Stack = data.HeldItem.Stack.Clone()
	decision := hold.rule.Select(pk)
	return decision, decision != PacketHoldKeep && reflect.DeepEqual(pk, before)
}
