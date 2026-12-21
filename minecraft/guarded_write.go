package minecraft

import (
	"bytes"
	"errors"
	"net"

	"github.com/sandertv/gophertunnel/minecraft/internal"
	"github.com/sandertv/gophertunnel/minecraft/protocol"
	"github.com/sandertv/gophertunnel/minecraft/protocol/packet"
)

// PacketAdmission calls publish synchronously while its caller's operation is
// still valid. It may decline to call publish and must never retain it. A false
// result from publish means no packet was queued.
type PacketAdmission func(publish func() bool)

// ErrPacketNotAdmitted means a guarded packet never joined the pending batch.
// The admission function, a contended queue or a manual hold may refuse it.
var ErrPacketNotAdmitted = errors.New("minecraft: packet not admitted to the pending batch")

type guardedPacketBytes struct {
	header    packet.Header
	wire      []byte
	payloadAt int
}

// WritePacketGuarded queues a packet only if admit publishes it. The queue lock
// is acquired without waiting at publication, so admit may hold locks its
// packet observers need. Observers run after admit returns in queue order and
// raw observers receive detached payloads. A packet that would be parked by a
// hold is refused. ItemRegistry is unsupported because it changes the codec.
func (conn *Conn) WritePacketGuarded(pk packet.Packet, admit PacketAdmission) error {
	if conn.ctx == nil {
		return net.ErrClosed
	}
	if _, changesCodec := pk.(*packet.ItemRegistry); changesCodec {
		return ErrPacketNotAdmitted
	}
	shield, translation := conn.shieldID.Load(), conn.actorIDs.Load()
	encoded, err := conn.encodeGuardedPacket(pk, shield, translation)
	if err != nil {
		return err
	}
	if len(encoded) == 0 {
		return ErrPacketNotAdmitted
	}
	var locked, queued bool
	var released []parkedPacket
	defer func() {
		if locked {
			conn.sendMu.Unlock()
		}
	}()
	admit(func() bool {
		if locked || !conn.sendMu.TryLock() {
			return false
		}
		locked = true
		if conn.ctx.Err() != nil || conn.shieldID.Load() != shield || conn.actorIDs.Load() != translation {
			return false
		}
		switch conn.selectLocked(pk, false) {
		case PacketHoldKeep:
			return false
		case PacketHoldRelease:
			released = conn.queueHeldLocked()
		}
		for _, part := range encoded {
			conn.bufferedSend = append(conn.bufferedSend, part.wire)
		}
		queued = true
		return true
	})
	if !queued {
		return ErrPacketNotAdmitted
	}
	observeHeldRelease(released)
	for _, part := range encoded {
		if conn.observes(part.header.PacketID) {
			conn.observe(part.header, bytes.Clone(part.wire[part.payloadAt:]), conn.LocalAddr(), conn.RemoteAddr())
		}
	}
	conn.observeQueuedPacket(pk, &conn.bufferedObservers, len(conn.bufferedSend))
	return nil
}

func (conn *Conn) encodeGuardedPacket(pk packet.Packet, shield int32, translation *protocol.ActorIDTranslation) ([]guardedPacketBytes, error) {
	conn.sendMu.Lock()
	defer conn.sendMu.Unlock()
	if conn.ctx.Err() != nil {
		return nil, conn.closeErr("write packet")
	}
	buf := internal.BufferPool.Get().(*bytes.Buffer)
	defer func() {
		buf.Reset()
		internal.BufferPool.Put(buf)
	}()
	var header packet.Header
	var encoded []guardedPacketBytes
	for _, converted := range conn.proto.ConvertFromLatest(pk, conn) {
		buf.Reset()
		payloadAt := EncodePacket(buf, &header, converted, conn.proto, shield, translation)
		encoded = append(encoded, guardedPacketBytes{header, bytes.Clone(buf.Bytes()), payloadAt})
	}
	return encoded, nil
}
