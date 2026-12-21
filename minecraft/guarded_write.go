package minecraft

import (
	"bytes"
	"errors"
	"net"

	"github.com/sandertv/gophertunnel/minecraft/protocol/packet"
)

// PacketAdmission calls publish synchronously while its caller's operation is
// still valid. It may decline to publish. It must call publish at most once,
// never retain it, and return without calling into the connection or waiting
// for a write or flush. The queue may remain locked until admission returns.
type PacketAdmission func(publish func() bool)

// ErrPacketNotAdmitted means a guarded packet never joined the pending batch.
// The admission function, a contended queue or a manual hold may refuse it.
var ErrPacketNotAdmitted = errors.New("minecraft: packet not admitted to the pending batch")

// WriteBlockClickGuarded queues a block click using the default packet codec if
// admit publishes it. Publication never waits for the queue. Only read-only
// hold selectors can inspect guarded clicks, and a click they would park is
// refused. Observers run after admission in queue order, with detached payloads
// for raw observers.
// The caller must keep pk and its contents read-only until the method returns,
// including during admission and observation.
func (conn *Conn) WriteBlockClickGuarded(pk *packet.InventoryTransaction, admit PacketAdmission) error {
	click, err := conn.encodeGuardedClick(pk)
	if err != nil {
		return err
	}

	var locked, queued bool
	var released []parkedPacket
	defer func() {
		if !locked {
			return
		}
		defer conn.sendMu.Unlock()
		if queued {
			observeHeldRelease(released)
			if conn.observes(click.header.PacketID) {
				conn.observe(click.header, bytes.Clone(click.wire[click.payloadAt:]), conn.LocalAddr(), conn.RemoteAddr())
			}
			conn.observeQueuedPacket(pk, &conn.bufferedObservers, len(conn.bufferedSend))
		}
	}()
	admit(func() bool {
		if locked || !conn.sendMu.TryLock() {
			return false
		}
		locked = true
		if conn.ctx.Err() != nil || conn.shieldID.Load() != click.shield {
			return false
		}
		if !conn.supportsGuardedHoldLocked() {
			return false
		}
		switch conn.selectLocked(pk, false) {
		case PacketHoldKeep:
			return false
		case PacketHoldRelease:
			released = conn.queueHeldLocked()
		}
		conn.bufferedSend = append(conn.bufferedSend, click.wire)
		queued = true
		return true
	})
	if !queued {
		return ErrPacketNotAdmitted
	}
	return nil
}

// SupportsGuardedBlockClicks reports whether the negotiated codec and current
// hold support guarded clicks. It also returns false while the queue is busy.
func (conn *Conn) SupportsGuardedBlockClicks() bool {
	if !conn.sendMu.TryLock() {
		return false
	}
	defer conn.sendMu.Unlock()
	return conn.supportsGuardedBlockClicksLocked()
}

func (conn *Conn) supportsGuardedBlockClicksLocked() bool {
	switch conn.proto.(type) {
	case proto, *proto, BasicProtocol, *BasicProtocol:
		return conn.ctx != nil && conn.ctx.Err() == nil && conn.supportsGuardedHoldLocked()
	default:
		return false
	}
}

func (conn *Conn) supportsGuardedHoldLocked() bool {
	hold := conn.holds.manual
	return hold == nil || hold.rule.SelectableOnly || hold.rule.SelectReadOnly
}

type encodedBlockClick struct {
	header    packet.Header
	wire      []byte
	payloadAt int
	shield    int32
}

func (conn *Conn) encodeGuardedClick(pk *packet.InventoryTransaction) (encodedBlockClick, error) {
	if !conn.sendMu.TryLock() {
		return encodedBlockClick{}, ErrPacketNotAdmitted
	}
	defer conn.sendMu.Unlock()
	if conn.ctx == nil || conn.ctx.Err() != nil {
		return encodedBlockClick{}, net.ErrClosed
	}
	if !conn.supportsGuardedBlockClicksLocked() {
		return encodedBlockClick{}, ErrPacketNotAdmitted
	}
	click := pk.CloneBlockClick()
	if click == nil {
		return encodedBlockClick{}, ErrPacketNotAdmitted
	}
	encoded := encodedBlockClick{shield: conn.shieldID.Load()}
	var buf bytes.Buffer
	encoded.payloadAt = EncodePacket(&buf, &encoded.header, click, conn.proto, encoded.shield, nil)
	encoded.wire = buf.Bytes()
	return encoded, nil
}
