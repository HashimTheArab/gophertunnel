package minecraft

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/sandertv/gophertunnel/minecraft/internal"
	"github.com/sandertv/gophertunnel/minecraft/protocol"
	"github.com/sandertv/gophertunnel/minecraft/protocol/login"
	"github.com/sandertv/gophertunnel/minecraft/protocol/packet"
)

func TestReadBatchRequiresBatchReading(t *testing.T) {
	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Close()

	if _, err := conn.ReadBatch(); !errors.Is(err, errBatchReadingDisabled) {
		t.Fatalf("ReadBatch error = %v, want %v", err, errBatchReadingDisabled)
	}
}

func TestBatchReadingOwnsBorrowedPackets(t *testing.T) {
	for _, test := range []struct {
		name  string
		store func(*Conn, *packetData)
		load  func(*Conn) *packetData
	}{
		{
			name: "collected",
			store: func(conn *Conn, data *packetData) {
				conn.collectPacket(data)
			},
			load: func(conn *Conn) *packetData { return conn.pendingBatch[0] },
		},
		{
			name:  "deferred",
			store: func(conn *Conn, data *packetData) { conn.deferPacket(data) },
			load:  func(conn *Conn) *packetData { return conn.batchDeferred[0] },
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			conn := &Conn{batchReading: true}
			borrowed := []byte{1, 2, 3}
			data := &packetData{
				h:       &packet.Header{PacketID: 1},
				full:    borrowed,
				payload: bytes.NewBuffer(borrowed[1:]),
			}

			test.store(conn, data)
			borrowed[1] = 9
			stored := test.load(conn)
			if stored.full[1] != 2 || stored.payload.Bytes()[0] != 2 {
				t.Fatalf("stored packet aliases decoder buffer: full=%v payload=%v", stored.full, stored.payload.Bytes())
			}
		})
	}
}

func TestPacketFuncPayloadDoesNotAliasDecoderBuffer(t *testing.T) {
	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Close()
	var captured []byte
	conn.packetFunc = func(_ packet.Header, payload []byte, _, _ net.Addr) {
		captured = payload
	}
	frame, err := encodePacket(&packet.Unknown{PacketID: 700, Payload: []byte{1, 2, 3}})
	if err != nil {
		t.Fatalf("encode packet: %v", err)
	}

	if _, err := parseData(frame, conn); err != nil {
		t.Fatalf("parse packet: %v", err)
	}
	clear(frame)
	if !bytes.Equal(captured, []byte{1, 2, 3}) {
		t.Fatalf("PacketFunc payload changed with decoder buffer: %v", captured)
	}
}

func TestBatchReadingRejectsSinglePacketReads(t *testing.T) {
	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Close()
	conn.batchReading = true

	tests := []struct {
		name string
		read func() error
	}{
		{name: "ReadPacket", read: func() error {
			_, err := conn.ReadPacket()
			return err
		}},
		{name: "ReadBytes", read: func() error {
			_, err := conn.ReadBytes()
			return err
		}},
		{name: "Read", read: func() error {
			_, err := conn.Read(make([]byte, 1))
			return err
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			conn.readDeadline = time.After(time.Millisecond)
			if err := test.read(); !errors.Is(err, errSinglePacketReadInBatchMode) {
				t.Fatalf("%s error = %v, want %v", test.name, err, errSinglePacketReadInBatchMode)
			}
		})
	}
}

func TestReadBatchReturnsAllDeferredPackets(t *testing.T) {
	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Close()
	conn.batchReading = true
	conn.deferPacket(&packetData{h: &packet.Header{PacketID: 700}, payload: bytes.NewBuffer(nil)})
	conn.deferPacket(&packetData{h: &packet.Header{PacketID: 701}, payload: bytes.NewBuffer(nil)})
	conn.flushBatch()

	packets, err := conn.ReadBatch()
	if err != nil {
		t.Fatalf("ReadBatch: %v", err)
	}
	if len(packets) != 2 || packets[0].ID() != 700 || packets[1].ID() != 701 {
		t.Fatalf("ReadBatch IDs = %v, want [700 701]", packetIDs(packets))
	}
}

func TestReadBatchPreservesDeferredBatchBoundaries(t *testing.T) {
	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Close()
	conn.batchReading = true
	conn.deferPacket(&packetData{h: &packet.Header{PacketID: 700}, payload: bytes.NewBuffer(nil)})
	conn.deferPacket(&packetData{h: &packet.Header{PacketID: 701}, payload: bytes.NewBuffer(nil)})
	conn.flushBatch()
	conn.deferPacket(&packetData{h: &packet.Header{PacketID: 702}, payload: bytes.NewBuffer(nil)})
	conn.flushBatch()

	first, err := conn.ReadBatch()
	if err != nil {
		t.Fatalf("ReadBatch first batch: %v", err)
	}
	if ids := packetIDs(first); len(ids) != 2 || ids[0] != 700 || ids[1] != 701 {
		t.Fatalf("first batch IDs = %v, want [700 701]", ids)
	}
	second, err := conn.ReadBatch()
	if err != nil {
		t.Fatalf("ReadBatch second batch: %v", err)
	}
	if ids := packetIDs(second); len(ids) != 1 || ids[0] != 702 {
		t.Fatalf("second batch IDs = %v, want [702]", ids)
	}
}

func TestReadBatchMergesDeferredAndCollectedFromSameBatch(t *testing.T) {
	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Close()
	conn.batchReading = true

	// One wire batch where a packet was deferred during login and a later packet was collected after
	// login completed must map to a single ReadBatch result, in wire order.
	conn.deferPacket(&packetData{h: &packet.Header{PacketID: 700}, payload: bytes.NewBuffer(nil)})
	conn.collectPacket(&packetData{h: &packet.Header{PacketID: 701}, payload: bytes.NewBuffer(nil)})
	conn.flushBatch()

	packets, err := conn.ReadBatch()
	if err != nil {
		t.Fatalf("ReadBatch: %v", err)
	}
	if ids := packetIDs(packets); len(ids) != 2 || ids[0] != 700 || ids[1] != 701 {
		t.Fatalf("ReadBatch IDs = %v, want [700 701] in one batch", ids)
	}
	conn.readDeadline = time.After(10 * time.Millisecond)
	if extra, err := conn.ReadBatch(); err == nil {
		t.Fatalf("wire batch was split: second ReadBatch returned %v", packetIDs(extra))
	}
}

func TestReadBatchDropsPacketsCollectedAfterClose(t *testing.T) {
	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()

	// A dialer-side conn: its pool contains Disconnect, so receiving one closes the connection.
	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Close()
	conn.pool = conn.proto.Packets(false)
	conn.batchReading = true
	conn.loggedIn = true

	disconnectFrame, err := encodePacket(&packet.Disconnect{})
	if err != nil {
		t.Fatalf("encode disconnect: %v", err)
	}
	gameplayFrame, err := encodePacket(&packet.Unknown{PacketID: 778})
	if err != nil {
		t.Fatalf("encode packet: %v", err)
	}

	// A batch [Disconnect, gameplay]: the disconnect closes the connection, so the gameplay packet
	// after it must be dropped, matching single-packet mode.
	if err := conn.receive(disconnectFrame); err != nil {
		t.Fatalf("receive disconnect: %v", err)
	}
	if err := conn.receive(gameplayFrame); err != nil {
		t.Fatalf("receive gameplay: %v", err)
	}
	conn.flushBatch()

	if packets, err := conn.ReadBatch(); err == nil {
		t.Fatalf("ReadBatch delivered post-close packets %v, want a close error", packetIDs(packets))
	}
}

func TestReadBatchOrdersDeferredAfterQueuedBatches(t *testing.T) {
	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Close()
	conn.batchReading = true

	// A batch is queued for reading first; a packet deferred afterwards must not overtake it.
	conn.collectPacket(&packetData{h: &packet.Header{PacketID: 700}, payload: bytes.NewBuffer(nil)})
	conn.flushBatch()
	conn.deferPacket(&packetData{h: &packet.Header{PacketID: 701}, payload: bytes.NewBuffer(nil)})
	conn.flushBatch()

	first, err := conn.ReadBatch()
	if err != nil {
		t.Fatalf("ReadBatch first batch: %v", err)
	}
	if ids := packetIDs(first); len(ids) != 1 || ids[0] != 700 {
		t.Fatalf("first batch IDs = %v, want [700]", ids)
	}
	second, err := conn.ReadBatch()
	if err != nil {
		t.Fatalf("ReadBatch second batch: %v", err)
	}
	if ids := packetIDs(second); len(ids) != 1 || ids[0] != 701 {
		t.Fatalf("second batch IDs = %v, want [701]", ids)
	}
}

func TestReadBatchPreservesOrderWhileBatchesArePublished(t *testing.T) {
	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Close()
	conn.batchReading = true

	const batchCount = 10_000
	producerDone := make(chan struct{})
	go func() {
		defer close(producerDone)
		for i := range batchCount {
			conn.collectPacket(&packetData{
				h:       &packet.Header{PacketID: uint32(1000 + i)},
				payload: bytes.NewBuffer(nil),
			})
			conn.flushBatch()
		}
	}()

	for i := range batchCount {
		packets, err := conn.ReadBatch()
		if err != nil {
			t.Fatalf("ReadBatch batch %d: %v", i, err)
		}
		if ids := packetIDs(packets); len(ids) != 1 || ids[0] != uint32(1000+i) {
			t.Fatalf("batch %d IDs = %v, want [%d]", i, ids, 1000+i)
		}
	}
	<-producerDone
}

func TestBatchReadQueueDoesNotRelocateFullBacklogAfterOneRead(t *testing.T) {
	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Close()

	batches := make([][]*packetData, batchQueueRetainedCapacity+1)
	for i := range batchQueueRetainedCapacity {
		batches[i] = []*packetData{{h: &packet.Header{PacketID: uint32(1000 + i)}}}
		conn.queueBatch(batches[i])
	}
	if _, ok := conn.takeBatch(); !ok {
		t.Fatal("takeBatch found an empty full queue")
	}

	// A FIFO that shifts the entire live backlog whenever a full queue loses and gains one entry
	// performs O(capacity) work per batch under steady load. The remaining entries must stay put.
	storage := conn.readBatches[:cap(conn.readBatches)]
	positions := make(map[*packetData]int, batchQueueRetainedCapacity-1)
	for i, batch := range storage {
		if len(batch) != 0 {
			positions[batch[0]] = i
		}
	}
	batches[batchQueueRetainedCapacity] = []*packetData{{h: &packet.Header{PacketID: 2000}}}
	conn.queueBatch(batches[batchQueueRetainedCapacity])
	storage = conn.readBatches[:cap(conn.readBatches)]
	for _, batch := range batches[1:batchQueueRetainedCapacity] {
		position := positions[batch[0]]
		if stored := storage[position]; len(stored) == 0 || stored[0] != batch[0] {
			t.Fatalf("queued batch moved from slot %d after one dequeue/enqueue", position)
		}
	}
	if allocs := testing.AllocsPerRun(100, func() {
		batch, ok := conn.takeBatch()
		if !ok {
			panic("takeBatch exhausted the full queue")
		}
		conn.queueBatch(batch)
	}); allocs != 0 {
		t.Fatalf("full-backlog dequeue/enqueue allocations = %v, want 0", allocs)
	}
}

func TestBatchReadQueueClearsAllSlotsAfterDrain(t *testing.T) {
	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Close()

	for i := range batchQueueRetainedCapacity {
		conn.queueBatch([]*packetData{{h: &packet.Header{PacketID: uint32(1000 + i)}}})
	}
	for range batchQueueRetainedCapacity / 2 {
		if _, ok := conn.takeBatch(); !ok {
			t.Fatal("takeBatch exhausted the full queue early")
		}
	}
	conn.queueBatch([]*packetData{{h: &packet.Header{PacketID: 2000}}})
	for range batchQueueRetainedCapacity/2 + 1 {
		if _, ok := conn.takeBatch(); !ok {
			t.Fatal("takeBatch exhausted the queue early")
		}
	}

	for i, batch := range conn.readBatches[:cap(conn.readBatches)] {
		if batch != nil {
			t.Fatalf("drained queue retained a batch in physical slot %d", i)
		}
	}
}

func TestBatchReadQueuePreservesOrderAcrossWrapAndGrowth(t *testing.T) {
	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Close()

	var want []uint32
	nextID := uint32(1000)
	for range batchQueueRetainedCapacity {
		conn.queueBatch([]*packetData{{h: &packet.Header{PacketID: nextID}}})
		want = append(want, nextID)
		nextID++
	}
	for range 3 {
		batch, ok := conn.takeBatch()
		if !ok || batch[0].h.PacketID != want[0] {
			t.Fatal("takeBatch broke order while preparing a wrapped queue")
		}
		want = want[1:]
	}
	for range 4 {
		conn.queueBatch([]*packetData{{h: &packet.Header{PacketID: nextID}}})
		want = append(want, nextID)
		nextID++
	}
	// The fourth append grows a full ring whose head is non-zero, exercising both copy segments.
	for cycle := range 500 {
		for range cycle%5 + 1 {
			conn.queueBatch([]*packetData{{h: &packet.Header{PacketID: nextID}}})
			want = append(want, nextID)
			nextID++
		}
		for range min(cycle%3+1, len(want)) {
			batch, ok := conn.takeBatch()
			if !ok {
				t.Fatal("takeBatch exhausted the mixed queue early")
			}
			if got := batch[0].h.PacketID; got != want[0] {
				t.Fatalf("takeBatch ID = %d, want %d", got, want[0])
			}
			want = want[1:]
		}
	}
	for len(want) != 0 {
		batch, ok := conn.takeBatch()
		if !ok {
			t.Fatal("takeBatch exhausted the final queue early")
		}
		if got := batch[0].h.PacketID; got != want[0] {
			t.Fatalf("takeBatch final ID = %d, want %d", got, want[0])
		}
		want = want[1:]
	}
	if len(conn.readBatches) != batchQueueRetainedCapacity {
		t.Fatalf("drained burst queue capacity = %d, want %d", len(conn.readBatches), batchQueueRetainedCapacity)
	}
	for i, batch := range conn.readBatches {
		if batch != nil {
			t.Fatalf("drained burst queue retained a batch in physical slot %d", i)
		}
	}
}

func TestReadBatchWakesForDeferredOnlyBatch(t *testing.T) {
	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Close()
	conn.batchReading = true

	type result struct {
		packets []packet.Packet
		err     error
	}
	resultCh := make(chan result, 1)
	started := make(chan struct{})
	go func() {
		close(started)
		packets, err := conn.ReadBatch()
		resultCh <- result{packets: packets, err: err}
	}()
	<-started

	// During login, a whole wire batch may consist only of packets deferred by the handshake.
	// Publishing that batch must wake a ReadBatch already waiting for incoming traffic.
	conn.deferPacket(&packetData{h: &packet.Header{PacketID: 700}, payload: bytes.NewBuffer(nil)})
	conn.flushBatch()

	select {
	case got := <-resultCh:
		if got.err != nil {
			t.Fatalf("ReadBatch: %v", got.err)
		}
		if ids := packetIDs(got.packets); len(ids) != 1 || ids[0] != 700 {
			t.Fatalf("ReadBatch IDs = %v, want [700]", ids)
		}
	case <-time.After(time.Second):
		t.Fatal("ReadBatch did not wake for a deferred-only batch")
	}
}

func TestReadBatchDrainsQueuedBatchBeforeDeadline(t *testing.T) {
	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Close()
	conn.batchReading = true
	deadline := make(chan time.Time)
	conn.readDeadline = deadline

	conn.collectPacket(&packetData{h: &packet.Header{PacketID: 700}, payload: bytes.NewBuffer(nil)})
	conn.flushBatch()
	close(deadline)

	packets, err := conn.ReadBatch()
	if err != nil {
		t.Fatalf("ReadBatch: %v", err)
	}
	if ids := packetIDs(packets); len(ids) != 1 || ids[0] != 700 {
		t.Fatalf("ReadBatch IDs = %v, want [700]", ids)
	}
	if _, err := conn.ReadBatch(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ReadBatch after drained queue error = %v, want %v", err, context.DeadlineExceeded)
	}
}

func TestReadBatchStopsAfterConnClosingDecodeError(t *testing.T) {
	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Close()
	conn.pool = conn.proto.Packets(false)
	conn.batchReading = true
	conn.disconnectOnInvalidPacket = true

	// A batch [valid, invalid, valid]: decoding the invalid packet closes the connection, so the valid
	// packet after it must not be delivered.
	conn.collectPacket(&packetData{h: &packet.Header{PacketID: 777}, payload: bytes.NewBuffer(nil)})
	conn.collectPacket(&packetData{h: &packet.Header{PacketID: packet.IDText}, payload: bytes.NewBuffer([]byte{0xff})})
	conn.collectPacket(&packetData{h: &packet.Header{PacketID: 778}, payload: bytes.NewBuffer(nil)})
	conn.flushBatch()

	packets, err := conn.ReadBatch()
	if err != nil {
		t.Fatalf("ReadBatch: %v", err)
	}
	if ids := packetIDs(packets); len(ids) != 1 || ids[0] != 777 {
		t.Fatalf("ReadBatch IDs = %v, want only [777]", ids)
	}
	if conn.ctx.Err() == nil {
		t.Fatal("invalid packet with disconnectOnInvalidPacket did not close the connection")
	}
}

func TestDecodePacketDoesNotApplyDisconnectPolicy(t *testing.T) {
	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()

	converted := false
	proto := conversionTrackingProtocol{Protocol: DefaultProtocol, called: &converted}
	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), proto, -1, false)
	defer conn.Close()
	conn.pool = conn.proto.Packets(false)
	conn.disconnectOnInvalidPacket = true

	payload := new(bytes.Buffer)
	(&packet.Transfer{Address: "example.com", Port: 19132}).Marshal(DefaultProtocol.NewWriter(payload, 0))
	_ = payload.WriteByte(0xff)
	data := &packetData{h: &packet.Header{PacketID: packet.IDTransfer}, payload: payload}
	if _, err := data.decodePacket(conn); err == nil {
		t.Fatal("decodePacket accepted malformed packet")
	}
	if conn.ctx.Err() != nil {
		t.Fatal("decodePacket applied the connection disconnect policy")
	}
	if converted {
		t.Fatal("decodePacket converted a malformed packet")
	}
}

type conversionTrackingProtocol struct {
	Protocol
	called *bool
}

func (p conversionTrackingProtocol) ConvertToLatest(pk packet.Packet, conn *Conn) []packet.Packet {
	*p.called = true
	return p.Protocol.ConvertToLatest(pk, conn)
}

func TestReadBatchDeliversPacketsBeforeDisconnect(t *testing.T) {
	packetFrame, err := encodePacket(&packet.Unknown{PacketID: 777})
	if err != nil {
		t.Fatalf("encode packet: %v", err)
	}
	disconnectFrame, err := encodePacket(&packet.Disconnect{})
	if err != nil {
		t.Fatalf("encode disconnect: %v", err)
	}

	// The batch is flushed and the context cancelled from the same goroutine, so a reader already
	// blocked on ReadBatch sees both ready at once. Repeat with a short pause so the reader reaches
	// the blocking select before the disconnect arrives, exposing the race.
	for range 50 {
		client, serverConn := net.Pipe()

		// A dialer-side conn: its pool contains Disconnect, so receiving one closes the connection.
		conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
		conn.pool = conn.proto.Packets(false)
		conn.batchReading = true
		conn.loggedIn = true

		type result struct {
			packets []packet.Packet
			err     error
		}
		resultCh := make(chan result, 1)
		go func() {
			packets, err := conn.ReadBatch()
			resultCh <- result{packets: packets, err: err}
		}()
		time.Sleep(time.Millisecond)

		if err := conn.receive(packetFrame); err != nil {
			t.Fatalf("receive packet: %v", err)
		}
		if err := conn.receive(disconnectFrame); err != nil {
			t.Fatalf("receive disconnect: %v", err)
		}

		select {
		case got := <-resultCh:
			if got.err != nil {
				t.Fatalf("ReadBatch lost the packets before the disconnect: %v", got.err)
			}
			if len(got.packets) != 1 || got.packets[0].ID() != 777 {
				t.Fatalf("pre-disconnect batch IDs = %v, want [777]", packetIDs(got.packets))
			}
		case <-time.After(time.Second):
			t.Fatal("ReadBatch did not return the batch preceding the disconnect")
		}
		if _, err := conn.ReadBatch(); err == nil {
			t.Fatal("ReadBatch after disconnect returned no error")
		}
		_ = conn.Close()
		_ = serverConn.Close()
	}
}

func packetIDs(packets []packet.Packet) []uint32 {
	ids := make([]uint32, len(packets))
	for i, pk := range packets {
		ids[i] = pk.ID()
	}
	return ids
}

func TestStartGameWritesPropertyData(t *testing.T) {
	t.Parallel()

	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()
	go func() {
		_, _ = io.Copy(io.Discard, serverConn)
	}()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Close()

	var got map[string]any
	conn.packetFunc = func(header packet.Header, payload []byte, _, _ net.Addr) {
		if header.PacketID != packet.IDStartGame {
			return
		}
		var start packet.StartGame
		start.Marshal(protocol.NewReader(bytes.NewBuffer(payload), 0, false))
		got = start.PropertyData
	}

	if err := conn.SendStartGame(GameData{
		PropertyData: map[string]any{
			"gophertunnel:test": int32(1),
		},
	}); err != nil {
		t.Fatalf("SendStartGame: %v", err)
	}

	if got["gophertunnel:test"] != int32(1) {
		t.Fatalf("StartGame.PropertyData = %#v, want gophertunnel:test=1", got)
	}
}

func TestGameDataRoundTripsDayCycleLockTime(t *testing.T) {
	t.Parallel()

	const want int32 = 12_345
	data := GameDataFromStartGame(&packet.StartGame{DayCycleLockTime: want})
	if data.DayCycleLockTime != want {
		t.Fatalf("GameData.DayCycleLockTime = %d, want %d", data.DayCycleLockTime, want)
	}

	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()
	go func() {
		_, _ = io.Copy(io.Discard, serverConn)
	}()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Close()

	var got int32
	conn.packetFunc = func(header packet.Header, payload []byte, _, _ net.Addr) {
		if header.PacketID != packet.IDStartGame {
			return
		}
		var start packet.StartGame
		start.Marshal(protocol.NewReader(bytes.NewBuffer(payload), 0, false))
		got = start.DayCycleLockTime
	}

	if err := conn.SendStartGame(data); err != nil {
		t.Fatalf("SendStartGame: %v", err)
	}
	if got != want {
		t.Fatalf("StartGame.DayCycleLockTime = %d, want %d", got, want)
	}
}

func TestResourcePacksInfoUsesConfiguredWorldTemplateFields(t *testing.T) {
	t.Parallel()

	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()
	go func() {
		_, _ = io.Copy(io.Discard, serverConn)
	}()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Close()

	templateUUID := uuid.MustParse("11111111-2222-3333-4444-555555555555")
	conn.forceDisableVibrantVisuals = true
	conn.resourcePackWorldTemplateUUID = templateUUID
	conn.resourcePackWorldTemplateVersion = "*"

	var got packet.ResourcePacksInfo
	conn.packetFunc = func(header packet.Header, payload []byte, _, _ net.Addr) {
		if header.PacketID != packet.IDResourcePacksInfo {
			return
		}
		got.Marshal(protocol.NewReader(bytes.NewBuffer(payload), 0, false))
	}

	if err := conn.handleClientToServerHandshake(); err != nil {
		t.Fatalf("handleClientToServerHandshake: %v", err)
	}

	if got.WorldTemplateUUID != templateUUID || got.WorldTemplateVersion != "*" {
		t.Fatalf("ResourcePacksInfo template = %s %q, want %s *", got.WorldTemplateUUID, got.WorldTemplateVersion, templateUUID)
	}
	if !got.ForceDisableVibrantVisuals {
		t.Fatal("ResourcePacksInfo ForceDisableVibrantVisuals = false, want true")
	}
}

func TestHandleLoginSkipsServerHandshakeWhenEncryptionDisabled(t *testing.T) {
	t.Parallel()

	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()
	go func() {
		_, _ = io.Copy(io.Discard, serverConn)
	}()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Close()
	conn.disableEncryption = true
	conn.authEnabled = false

	var identityData login.IdentityData
	defaultIdentityData(&identityData)
	var clientData login.ClientData
	defaultClientData("127.0.0.1:19132", identityData.DisplayName, &clientData)
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	var sawServerHandshake, sawResourcePacksInfo bool
	conn.packetFunc = func(header packet.Header, _ []byte, _, _ net.Addr) {
		switch header.PacketID {
		case packet.IDServerToClientHandshake:
			sawServerHandshake = true
		case packet.IDResourcePacksInfo:
			sawResourcePacksInfo = true
		}
	}

	err = conn.handleLogin(&packet.Login{ConnectionRequest: login.EncodeOffline(identityData, clientData, key)})
	if err != nil {
		t.Fatalf("handleLogin: %v", err)
	}
	if sawServerHandshake {
		t.Fatal("ServerToClientHandshake was sent despite disabled encryption")
	}
	if !sawResourcePacksInfo {
		t.Fatal("ResourcePacksInfo was not sent")
	}
	if !conn.handshakeComplete {
		t.Fatal("handshakeComplete = false, want true")
	}
}

func TestClientCacheStatusSendsEmptyResourcePackStack(t *testing.T) {
	t.Parallel()

	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()
	go func() {
		_, _ = io.Copy(io.Discard, serverConn)
	}()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Close()
	conn.handshakeComplete = true

	var got packet.ResourcePackStack
	var sawResourcePackStack bool
	conn.packetFunc = func(header packet.Header, payload []byte, _, _ net.Addr) {
		if header.PacketID == packet.IDResourcePackStack {
			sawResourcePackStack = true
			got.Marshal(protocol.NewReader(bytes.NewBuffer(payload), 0, false))
		}
	}

	if err := conn.handleClientCacheStatus(&packet.ClientCacheStatus{Enabled: true}); err != nil {
		t.Fatalf("handleClientCacheStatus: %v", err)
	}
	if !sawResourcePackStack {
		t.Fatal("ResourcePackStack was not sent")
	}
	if got.BaseGameVersion != "*" {
		t.Fatalf("ResourcePackStack.BaseGameVersion = %q, want *", got.BaseGameVersion)
	}
	if len(got.Experiments) != 0 || got.ExperimentsPreviouslyToggled {
		t.Fatalf("ResourcePackStack experiments = %#v previouslyToggled=%v, want none/false", got.Experiments, got.ExperimentsPreviouslyToggled)
	}
}

func TestHandleRequestNetworkSettingsProtocolMismatch(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		clientProtocol int32
		acceptedExtra  []Protocol
		message        func(clientProtocol int32) string
		wantMessage    string
		wantReason     int32
		wantStatus     int32
	}{
		{
			name:           "newer client with message",
			clientProtocol: protocol.CurrentProtocol + 1,
			message:        func(clientProtocol int32) string { return "Lunar is updating, check back soon." },
			wantMessage:    "Lunar is updating, check back soon.",
			wantReason:     packet.DisconnectReasonOutdatedServer,
			wantStatus:     packet.PlayStatusLoginFailedServer,
		},
		{
			// Older clients may predate the current Disconnect wire layout, so they only get the
			// vanilla PlayStatus flow even when a message callback is set.
			name:           "older client never gets the custom disconnect",
			clientProtocol: 1,
			message:        func(clientProtocol int32) string { return "Please update Minecraft." },
			wantStatus:     packet.PlayStatusLoginFailedClient,
		},
		{
			name:           "no callback sends only the play status",
			clientProtocol: protocol.CurrentProtocol + 1,
			wantStatus:     packet.PlayStatusLoginFailedServer,
		},
		{
			name:           "empty message sends only the play status",
			clientProtocol: protocol.CurrentProtocol + 1,
			message:        func(clientProtocol int32) string { return "" },
			wantStatus:     packet.PlayStatusLoginFailedServer,
		},
		{
			// A client older than one accepted protocol is not "newer than the listener", even
			// when it is ahead of protocol.CurrentProtocol.
			name:           "client below a newer accepted protocol gets only the play status",
			clientProtocol: protocol.CurrentProtocol + 1,
			acceptedExtra:  []Protocol{overrideIDProtocol{Protocol: proto{}, id: protocol.CurrentProtocol + 2}},
			message:        func(clientProtocol int32) string { return "Lunar is updating" },
			wantStatus:     packet.PlayStatusLoginFailedServer,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			client, serverConn := net.Pipe()
			defer client.Close()

			conn := newConn(serverConn, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, true)
			conn.acceptedProto = append([]Protocol{proto{}}, tt.acceptedExtra...)
			conn.protocolMismatchMessage = tt.message

			if err := conn.handleRequestNetworkSettings(&packet.RequestNetworkSettings{ClientProtocol: tt.clientProtocol}); err == nil {
				t.Fatal("handleRequestNetworkSettings accepted a mismatched protocol version")
			}
			go func() {
				_ = conn.Flush()
			}()

			if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatalf("set read deadline: %v", err)
			}
			packets, err := packet.NewDecoder(client).Decode()
			if err != nil {
				t.Fatalf("decode rejection packets: %v", err)
			}
			wantCount := 1
			if tt.wantMessage != "" {
				wantCount = 2
			}
			if len(packets) != wantCount {
				t.Fatalf("decoded packet count = %d, want %d", len(packets), wantCount)
			}

			if tt.wantMessage != "" {
				buf := bytes.NewBuffer(packets[0])
				var header packet.Header
				if err := header.Read(buf); err != nil {
					t.Fatalf("read Disconnect header: %v", err)
				}
				if header.PacketID != packet.IDDisconnect {
					t.Fatalf("first packet ID = %d, want Disconnect", header.PacketID)
				}
				var disconnect packet.Disconnect
				disconnect.Marshal(protocol.NewReader(buf, 0, false))
				if disconnect.Message != tt.wantMessage {
					t.Fatalf("disconnect message = %q, want %q", disconnect.Message, tt.wantMessage)
				}
				if disconnect.Reason != tt.wantReason {
					t.Fatalf("disconnect reason = %d, want %d", disconnect.Reason, tt.wantReason)
				}
			}

			buf := bytes.NewBuffer(packets[wantCount-1])
			var header packet.Header
			if err := header.Read(buf); err != nil {
				t.Fatalf("read PlayStatus header: %v", err)
			}
			if header.PacketID != packet.IDPlayStatus {
				t.Fatalf("last packet ID = %d, want PlayStatus", header.PacketID)
			}
			var status packet.PlayStatus
			status.Marshal(protocol.NewReader(buf, 0, false))
			if status.Status != tt.wantStatus {
				t.Fatalf("play status = %d, want %d", status.Status, tt.wantStatus)
			}
		})
	}
}

func TestHandleRequestNetworkSettingsAcceptNewerProtocols(t *testing.T) {
	t.Parallel()

	newest := overrideIDProtocol{Protocol: proto{}, id: protocol.CurrentProtocol + 2}
	tests := []struct {
		name           string
		clientProtocol int32
		acceptedExtra  []Protocol
		wantAccepted   bool
		wantProtocol   int32
	}{
		{
			name:           "newer client is served with the newest protocol",
			clientProtocol: protocol.CurrentProtocol + 5,
			acceptedExtra:  []Protocol{newest},
			wantAccepted:   true,
			wantProtocol:   newest.ID(),
		},
		{
			// Leniency only covers clients ahead of the listener: an old version whose packets we
			// genuinely cannot encode is still rejected.
			name:           "older client is still rejected",
			clientProtocol: 1,
			wantAccepted:   false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			client, serverConn := net.Pipe()
			defer client.Close()
			go func() {
				_, _ = io.Copy(io.Discard, client)
			}()

			conn := newConn(serverConn, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, true)
			conn.acceptedProto = append([]Protocol{proto{}}, tt.acceptedExtra...)
			conn.acceptNewerProtocols = true
			conn.compression = packet.DefaultCompression

			err := conn.handleRequestNetworkSettings(&packet.RequestNetworkSettings{ClientProtocol: tt.clientProtocol})
			if tt.wantAccepted {
				if err != nil {
					t.Fatalf("handleRequestNetworkSettings rejected a newer client: %v", err)
				}
				if conn.proto.ID() != tt.wantProtocol {
					t.Fatalf("conn protocol = %d, want %d", conn.proto.ID(), tt.wantProtocol)
				}
			} else if err == nil {
				t.Fatal("handleRequestNetworkSettings accepted an older client")
			}
		})
	}
}

// overrideIDProtocol wraps a Protocol, overriding only its reported ID.
type overrideIDProtocol struct {
	Protocol
	id int32
}

func (p overrideIDProtocol) ID() int32 { return p.id }

func TestDisconnectWritesDisconnectPacket(t *testing.T) {
	t.Parallel()

	client, serverConn := net.Pipe()
	defer client.Close()

	conn := newConn(serverConn, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	errCh := make(chan error, 1)
	go func() {
		errCh <- conn.Disconnect("closing")
	}()

	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	packets, err := packet.NewDecoder(client).Decode()
	if err != nil {
		t.Fatalf("decode disconnect packet: %v", err)
	}
	if len(packets) != 1 {
		t.Fatalf("decoded packet count = %d, want 1", len(packets))
	}
	buf := bytes.NewBuffer(packets[0])
	var header packet.Header
	if err := header.Read(buf); err != nil {
		t.Fatalf("read packet header: %v", err)
	}
	if header.PacketID != packet.IDDisconnect {
		t.Fatalf("packet ID = %d, want Disconnect", header.PacketID)
	}
	var disconnect packet.Disconnect
	disconnect.Marshal(protocol.NewReader(buf, 0, false))
	if disconnect.Message != "closing" {
		t.Fatalf("disconnect message = %q, want closing", disconnect.Message)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
}

func TestDisconnectPacketWritesDisconnectReason(t *testing.T) {
	t.Parallel()

	client, serverConn := net.Pipe()
	defer client.Close()

	conn := newConn(serverConn, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	errCh := make(chan error, 1)
	go func() {
		errCh <- conn.DisconnectPacket(packet.Disconnect{
			Reason:          packet.DisconnectReasonServerFull,
			FilteredMessage: "Server Full",
		})
	}()

	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	packets, err := packet.NewDecoder(client).Decode()
	if err != nil {
		t.Fatalf("decode disconnect packet: %v", err)
	}
	if len(packets) != 1 {
		t.Fatalf("decoded packet count = %d, want 1", len(packets))
	}
	buf := bytes.NewBuffer(packets[0])
	var header packet.Header
	if err := header.Read(buf); err != nil {
		t.Fatalf("read packet header: %v", err)
	}
	if header.PacketID != packet.IDDisconnect {
		t.Fatalf("packet ID = %d, want Disconnect", header.PacketID)
	}
	var disconnect packet.Disconnect
	disconnect.Marshal(protocol.NewReader(buf, 0, false))
	if disconnect.Reason != packet.DisconnectReasonServerFull {
		t.Fatalf("disconnect reason = %d, want %d", disconnect.Reason, packet.DisconnectReasonServerFull)
	}
	if disconnect.FilteredMessage != "Server Full" {
		t.Fatalf("filtered message = %q, want Server Full", disconnect.FilteredMessage)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("DisconnectPacket: %v", err)
	}
}

func TestReceiveDisconnectPreservesPacketReason(t *testing.T) {
	t.Parallel()

	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	conn.pool = conn.proto.Packets(false)
	defer conn.Close()

	var buf bytes.Buffer
	header := packet.Header{PacketID: packet.IDDisconnect}
	if err := header.Write(&buf); err != nil {
		t.Fatalf("write header: %v", err)
	}
	(&packet.Disconnect{
		Reason:          packet.DisconnectReasonServerFull,
		Message:         "",
		FilteredMessage: "Server Full",
	}).Marshal(protocol.NewWriter(&buf, 0))

	if err := conn.receive(buf.Bytes()); err != nil {
		t.Fatalf("receive disconnect: %v", err)
	}

	cause := context.Cause(conn.Context())
	var packetErr *DisconnectPacketError
	if !errors.As(cause, &packetErr) {
		t.Fatalf("cause %v does not contain DisconnectPacketError", cause)
	}
	if packetErr.Reason != packet.DisconnectReasonServerFull {
		t.Fatalf("reason = %d, want %d", packetErr.Reason, packet.DisconnectReasonServerFull)
	}
	if packetErr.FilteredMessage != "Server Full" {
		t.Fatalf("filtered message = %q, want Server Full", packetErr.FilteredMessage)
	}
	if packetErr.Error() != "Server Full" {
		t.Fatalf("error = %q, want Server Full", packetErr.Error())
	}

	var legacyErr DisconnectError
	if !errors.As(cause, &legacyErr) {
		t.Fatalf("cause %v does not contain legacy DisconnectError", cause)
	}
	if legacyErr.Error() != "Server Full" {
		t.Fatalf("legacy error = %q, want Server Full", legacyErr.Error())
	}
}

func TestAbortCancelsContextAndClosesTransport(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)

	if err := conn.Abort(); err != nil {
		t.Fatalf("Abort: %v", err)
	}
	select {
	case <-conn.Context().Done():
	case <-time.After(time.Second):
		t.Fatal("Abort did not cancel connection context")
	}
	readDone := make(chan error, 1)
	go func() {
		_, err := peer.Read(make([]byte, 1))
		readDone <- err
	}()
	select {
	case err := <-readDone:
		if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("peer read error = %v, want terminal close", err)
		}
	case <-time.After(time.Second):
		t.Fatal("peer read remained blocked after Abort")
	}
	if err := conn.Abort(); err != nil {
		t.Fatalf("second Abort: %v", err)
	}
}

func TestAbortUnblocksCloseStuckFlushing(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	observed := &writeObservedConn{Conn: client, started: make(chan struct{})}
	conn := newConn(observed, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	if _, err := conn.Write([]byte{1}); err != nil {
		t.Fatalf("queue write: %v", err)
	}

	closeDone := make(chan error, 1)
	go func() { closeDone <- conn.Close() }()
	select {
	case <-observed.started:
	case <-time.After(time.Second):
		t.Fatal("Close did not begin its flush")
	}
	if err := conn.Abort(); err != nil {
		t.Fatalf("Abort: %v", err)
	}
	select {
	case <-closeDone:
	case <-time.After(time.Second):
		t.Fatal("Abort did not unblock Close")
	}
	select {
	case <-conn.Context().Done():
	case <-time.After(time.Second):
		t.Fatal("connection context remained active")
	}
}

// drainingTransport models a transport whose Close waits for the peer to acknowledge written data
// until Abort ends that wait, like NetherNet.
type drainingTransport struct {
	net.Conn
	closing     chan struct{}
	aborted     chan struct{}
	closingOnce sync.Once
	abortOnce   sync.Once
	aborts      atomic.Int32
	closes      atomic.Int32
}

func newDrainingTransport(t *testing.T, c net.Conn) *drainingTransport {
	transport := &drainingTransport{Conn: c, closing: make(chan struct{}), aborted: make(chan struct{})}
	// Ends a wait the code under test left behind, so a regression fails the test instead of hanging it.
	t.Cleanup(func() { transport.abortOnce.Do(func() { close(transport.aborted) }) })
	return transport
}

func (c *drainingTransport) Close() error {
	c.closes.Add(1)
	c.closingOnce.Do(func() { close(c.closing) })
	<-c.aborted
	return c.Conn.Close()
}

func (c *drainingTransport) Abort() error {
	c.aborts.Add(1)
	c.abortOnce.Do(func() { close(c.aborted) })
	return c.Conn.Close()
}

// TestAbortDoesNotWaitForTransportDrain covers a transport whose Close waits for the peer: Abort
// must use the transport's Abort instead.
func TestAbortDoesNotWaitForTransportDrain(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	transport := newDrainingTransport(t, client)
	conn := newConn(transport, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)

	done := make(chan error, 1)
	go func() { done <- conn.Abort() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Abort: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Abort waited for the transport to drain")
	}
	if got := transport.aborts.Load(); got != 1 {
		t.Fatalf("transport Abort calls = %d, want 1", got)
	}
	if got := transport.closes.Load(); got != 0 {
		t.Fatalf("transport Close calls after Abort = %d, want 0", got)
	}
}

// TestAbortEndsCloseWaitingForTransportDrain covers Close waiting for the peer to acknowledge what was
// written: it must use the transport's Close, and Abort must end that wait.
func TestAbortEndsCloseWaitingForTransportDrain(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	transport := newDrainingTransport(t, client)
	conn := newConn(transport, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)

	closeDone := make(chan error, 1)
	go func() { closeDone <- conn.Close() }()
	select {
	case <-transport.closing:
	case <-time.After(time.Second):
		t.Fatal("Close did not close the transport")
	}
	if got := transport.aborts.Load(); got != 0 {
		t.Fatalf("Close called transport Abort %d times, want 0", got)
	}
	abortDone := make(chan error, 1)
	go func() { abortDone <- conn.Abort() }()
	for _, done := range []chan error{abortDone, closeDone} {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("Abort did not end Close waiting for the transport")
		}
	}
}

func TestConn_WritePacketIfRejectsDuringCloseFlush(t *testing.T) {
	client, peer := net.Pipe()
	transport := &writeObservedConn{Conn: client, started: make(chan struct{})}
	conn := newConn(transport, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	t.Cleanup(func() {
		_ = peer.Close()
		_ = client.Close()
	})
	if err := conn.WritePacket(testPacket(700)); err != nil {
		t.Fatal(err)
	}
	queued := false
	conn.SetQueueObserver(func(packet.Packet, bool) func() {
		queued = true
		return nil
	})

	closed := make(chan struct{})
	go func() {
		defer close(closed)
		_ = conn.Close()
	}()
	select {
	case <-transport.started:
	case <-time.After(time.Second):
		t.Fatal("Close did not start flushing")
	}
	checked := false
	accepted, err := conn.WritePacketIf(testPacket(701), func() bool {
		checked = true
		return true
	})
	_ = peer.Close()
	<-closed

	if accepted || !errors.Is(err, net.ErrClosed) || checked || queued {
		t.Fatalf("guarded write during Close: accepted=%v, err=%v, checked=%v, queued=%v", accepted, err, checked, queued)
	}
}

func TestAbortUnblocksInFlightWritesWithoutPanic(t *testing.T) {
	operations := []struct {
		name    string
		prepare func(*testing.T, *Conn) func() error
	}{
		{
			name: "Flush",
			prepare: func(t *testing.T, conn *Conn) func() error {
				t.Helper()
				if _, err := conn.Write([]byte{1}); err != nil {
					t.Fatalf("queue write: %v", err)
				}
				return conn.Flush
			},
		},
		{
			name: "WritePacketDirect",
			prepare: func(_ *testing.T, conn *Conn) func() error {
				return func() error { return conn.WritePacketDirect(&packet.PlayStatus{}) }
			},
		},
	}
	transports := []struct {
		name string
		wrap func(net.Conn) net.Conn
	}{
		{name: "io.ErrClosedPipe", wrap: func(conn net.Conn) net.Conn { return conn }},
		{name: "net.ErrClosed", wrap: func(conn net.Conn) net.Conn { return pipeConn{Conn: conn} }},
	}
	for _, operation := range operations {
		t.Run(operation.name, func(t *testing.T) {
			for _, transport := range transports {
				t.Run(transport.name, func(t *testing.T) {
					client, peer := net.Pipe()
					defer peer.Close()
					observed := &writeObservedConn{Conn: transport.wrap(client), started: make(chan struct{})}
					conn := newConn(observed, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
					run := operation.prepare(t, conn)

					type result struct {
						err       error
						recovered any
					}
					done := make(chan result, 1)
					go func() {
						res := result{}
						defer func() {
							res.recovered = recover()
							done <- res
						}()
						res.err = run()
					}()

					select {
					case <-observed.started:
					case <-time.After(time.Second):
						t.Fatal("write did not start")
					}
					if err := conn.Abort(); err != nil {
						t.Fatalf("Abort: %v", err)
					}

					select {
					case res := <-done:
						if res.recovered != nil {
							t.Fatalf("write panicked: %v", res.recovered)
						}
						if !errors.Is(res.err, net.ErrClosed) {
							t.Fatalf("write error = %v, want net.ErrClosed", res.err)
						}
					case <-time.After(time.Second):
						t.Fatal("write remained blocked after Abort")
					}
				})
			}
		})
	}
}

func TestClosePanicStillCancelsAndClosesTransport(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	panicking := &panicWriteConn{Conn: client, closed: make(chan struct{})}
	conn := newConn(panicking, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	if _, err := conn.Write([]byte{1}); err != nil {
		t.Fatalf("queue write: %v", err)
	}

	err := conn.Close()
	if err == nil || !strings.Contains(err.Error(), "panic flushing connection") {
		t.Fatalf("Close error = %v, want recovered flush panic", err)
	}
	select {
	case <-panicking.closed:
	case <-time.After(time.Second):
		t.Fatal("Close panic left raw transport open")
	}
	select {
	case <-conn.Context().Done():
	case <-time.After(time.Second):
		t.Fatal("Close panic left context active")
	}
}

func TestZeroValueConnCloseDoesNotPanic(t *testing.T) {
	conn := &Conn{}
	if err := conn.Close(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Close error = %v, want net.ErrClosed", err)
	}
	if err := conn.Close(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("second Close error = %v, want net.ErrClosed", err)
	}
	if err := conn.Abort(); err != nil {
		t.Fatalf("Abort error = %v, want nil", err)
	}
}

func TestHandleEncodeErrorReturnsActiveTransportError(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Abort()

	want := errors.New("send queue full")
	err := conn.handleEncodeError(want, "flush")
	if !errors.Is(err, want) {
		t.Fatalf("handleEncodeError error = %v, want %v", err, want)
	}
}

type writeObservedConn struct {
	net.Conn
	started chan struct{}
	once    sync.Once
}

func (c *writeObservedConn) Write(p []byte) (int, error) {
	c.once.Do(func() { close(c.started) })
	return c.Conn.Write(p)
}

type panicWriteConn struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func (c *panicWriteConn) Write([]byte) (int, error) {
	panic("write panic")
}

func (c *panicWriteConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func TestClientToServerHandshakeMarksComplete(t *testing.T) {
	t.Parallel()

	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()
	go func() {
		_, _ = io.Copy(io.Discard, serverConn)
	}()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Close()

	if conn.handshakeComplete {
		t.Fatal("handshakeComplete was true before ClientToServerHandshake")
	}
	if err := conn.handleClientToServerHandshake(); err != nil {
		t.Fatalf("handleClientToServerHandshake: %v", err)
	}
	if !conn.handshakeComplete {
		t.Fatal("handshakeComplete was false after ClientToServerHandshake")
	}
}

func TestHandleResourcePacksInfoCountsURLDownloadedPacks(t *testing.T) {
	t.Parallel()

	urlPackID := uuid.MustParse("550e8400-e29b-41d4-a716-446655440000")
	chunkPackID := uuid.MustParse("550e8400-e29b-41d4-a716-446655440002")
	urlPack := testResourcePackArchive(t, urlPackID)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(urlPack)
	}))
	defer server.Close()

	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()
	go func() {
		_, _ = io.Copy(io.Discard, serverConn)
	}()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, time.Second/20, false)
	defer conn.Close()

	err := conn.handleResourcePacksInfo(&packet.ResourcePacksInfo{TexturePacks: []protocol.TexturePackInfo{
		{
			UUID:        urlPackID,
			Version:     "1.0.0",
			Size:        uint64(len(urlPack)),
			DownloadURL: server.URL,
		},
		{
			UUID:    chunkPackID,
			Version: "1.0.0",
			Size:    1,
		},
	}})
	if err != nil {
		t.Fatalf("handleResourcePacksInfo: %v", err)
	}
	if conn.packQueue.packAmount != 1 {
		t.Fatalf("packAmount = %d, want 1", conn.packQueue.packAmount)
	}
	if _, ok := conn.packQueue.downloadingPacks[resourcePackDownloadID(chunkPackID.String(), "1.0.0")]; !ok {
		t.Fatalf("chunk pack was not queued for chunk download")
	}
	if len(conn.resourcePacks) != 1 {
		t.Fatalf("resourcePacks length = %d, want 1", len(conn.resourcePacks))
	}
}

// URL pack downloads must go through the Dialer's HTTPClient so callers can observe or restrict them.
func TestHandleResourcePacksInfoDownloadsURLPacksWithTheDialerClient(t *testing.T) {
	t.Parallel()

	urlPackID := uuid.MustParse("550e8400-e29b-41d4-a716-446655440000")
	urlPack := testResourcePackArchive(t, urlPackID)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(urlPack)
	}))
	defer server.Close()

	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()
	go func() {
		_, _ = io.Copy(io.Discard, serverConn)
	}()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, time.Second/20, false)
	defer conn.Close()
	var requests atomic.Int32
	conn.httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		requests.Add(1)
		return http.DefaultTransport.RoundTrip(r)
	})}

	err := conn.handleResourcePacksInfo(&packet.ResourcePacksInfo{TexturePacks: []protocol.TexturePackInfo{{
		UUID:        urlPackID,
		Version:     "1.0.0",
		Size:        uint64(len(urlPack)),
		DownloadURL: server.URL,
	}}})
	if err != nil {
		t.Fatalf("handleResourcePacksInfo: %v", err)
	}
	if requests.Load() != 1 || len(conn.resourcePacks) != 1 {
		t.Fatalf("requests = %d, packs = %d; want the pack fetched once through the dialer client", requests.Load(), len(conn.resourcePacks))
	}
}

func TestHandleResourcePacksInfoFallsBackWhenURLExceedsAdvertisedSize(t *testing.T) {
	t.Parallel()

	urlPackID := uuid.MustParse("550e8400-e29b-41d4-a716-446655440000")
	urlPack := testResourcePackArchive(t, urlPackID)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(append(urlPack, 0))
	}))
	defer server.Close()

	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()
	go func() {
		_, _ = io.Copy(io.Discard, serverConn)
	}()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, time.Second/20, false)
	defer conn.Close()

	err := conn.handleResourcePacksInfo(&packet.ResourcePacksInfo{TexturePacks: []protocol.TexturePackInfo{
		{
			UUID:        urlPackID,
			Version:     "1.0.0",
			Size:        uint64(len(urlPack)),
			DownloadURL: server.URL,
		},
	}})
	if err != nil {
		t.Fatalf("handleResourcePacksInfo: %v", err)
	}
	if conn.packQueue.packAmount != 1 {
		t.Fatalf("packAmount = %d, want 1", conn.packQueue.packAmount)
	}
	if _, ok := conn.packQueue.downloadingPacks[resourcePackDownloadID(urlPackID.String(), "1.0.0")]; !ok {
		t.Fatalf("oversized URL pack was not queued for chunk download fallback")
	}
	if len(conn.resourcePacks) != 0 {
		t.Fatalf("resourcePacks length = %d, want 0", len(conn.resourcePacks))
	}
}

func TestHandleResourcePacksInfoFallsBackWhenURLPackIdentityMismatch(t *testing.T) {
	t.Parallel()

	advertisedPackID := uuid.MustParse("550e8400-e29b-41d4-a716-446655440000")
	urlPack := testResourcePackArchive(t, uuid.MustParse("550e8400-e29b-41d4-a716-446655440002"))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(urlPack)
	}))
	defer server.Close()

	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()
	go func() {
		_, _ = io.Copy(io.Discard, serverConn)
	}()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, time.Second/20, false)
	defer conn.Close()

	err := conn.handleResourcePacksInfo(&packet.ResourcePacksInfo{TexturePacks: []protocol.TexturePackInfo{
		{
			UUID:        advertisedPackID,
			Version:     "1.0.0",
			Size:        uint64(len(urlPack)),
			DownloadURL: server.URL,
		},
	}})
	if err != nil {
		t.Fatalf("handleResourcePacksInfo: %v", err)
	}
	if conn.packQueue.packAmount != 1 {
		t.Fatalf("packAmount = %d, want 1", conn.packQueue.packAmount)
	}
	if _, ok := conn.packQueue.downloadingPacks[resourcePackDownloadID(advertisedPackID.String(), "1.0.0")]; !ok {
		t.Fatalf("mismatched URL pack was not queued for chunk download fallback")
	}
	if len(conn.resourcePacks) != 0 {
		t.Fatalf("resourcePacks length = %d, want 0", len(conn.resourcePacks))
	}
}

func testResourcePackArchive(t *testing.T, id uuid.UUID) []byte {
	t.Helper()

	buf := new(bytes.Buffer)
	zw := zip.NewWriter(buf)
	w, err := zw.Create("manifest.json")
	if err != nil {
		t.Fatalf("create manifest: %v", err)
	}
	_, _ = w.Write([]byte(`{
		"format_version": 2,
		"header": {
			"name": "test pack",
			"description": "test pack",
			"uuid": "` + id.String() + `",
			"version": [1, 0, 0],
			"min_engine_version": [1, 20, 0]
		},
		"modules": [{
			"description": "test pack",
			"type": "resources",
			"uuid": "550e8400-e29b-41d4-a716-446655440001",
			"version": [1, 0, 0]
		}]
	}`))
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}

// TestConn_AcceptPacketHeader checks filtering before decoding and internal handling.
func TestConn_AcceptPacketHeader(t *testing.T) {
	for _, ready := range []bool{false, true} {
		t.Run(fmt.Sprint("ready=", ready), func(t *testing.T) {
			client, peer := net.Pipe()
			defer peer.Close()
			conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
			defer conn.Close()
			conn.pool = conn.proto.Packets(false)
			conn.batchReading = true
			conn.handoff = HandoffAfterLogin
			conn.handedOff = ready
			// Awaiting the login's answer, so a PlayStatus reaching the state machine would hand off.
			conn.expect(packet.IDResourcePacksInfo, packet.IDServerToClientHandshake, packet.IDPlayStatus, packet.IDStartGame)
			conn.disconnectOnInvalidPacket = true
			conn.acceptPacketHeader = func(h packet.Header) bool { return h.PacketID == 777 }
			observed := 0
			conn.packetFunc = func(packet.Header, []byte, net.Addr, net.Addr) { observed++ }
			for _, id := range []uint32{packet.IDDisconnect, packet.IDPlayStatus, packet.IDNetworkSettings} {
				var frame bytes.Buffer
				if err := (&packet.Header{PacketID: id}).Write(&frame); err != nil {
					t.Fatal(err)
				}
				// These bodies are deliberately missing. Filtering must happen before decoding them.
				if err := conn.receive(frame.Bytes()); err != nil {
					t.Fatal(err)
				}
			}
			if conn.ctx.Err() != nil || conn.loginSuccessReceived || conn.handedOff != ready || len(conn.pendingBatch) != 0 || len(conn.batchDeferred) != 0 {
				t.Fatal("rejected packets changed connection state")
			}
			if observed != 3 {
				t.Fatalf("observed %d packets, want 3", observed)
			}
			conn.handedOff = true
			frame, err := encodePacket(&packet.Unknown{PacketID: 777, Payload: []byte{42}})
			if err != nil {
				t.Fatal(err)
			}
			if err := conn.receive(frame); err != nil {
				t.Fatal(err)
			}
			conn.flushBatch()
			_ = conn.SetReadDeadline(time.Now().Add(time.Second))
			batch, err := conn.ReadBatch()
			if err != nil {
				t.Fatal(err)
			}
			if len(batch) != 1 || batch[0].ID() != 777 {
				t.Fatalf("unexpected batch: %v", batch)
			}
		})
	}
}

func TestReadBatchRawKeepsBytesAndDecodesOnlySelected(t *testing.T) {
	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Close()
	conn.pool = conn.proto.Packets(false)
	conn.batchReading = true
	conn.loggedIn = true

	text := &packet.Text{TextType: packet.TextTypeRaw, Message: "hi", XUID: "1"}
	var frames [][]byte
	for _, pk := range []packet.Packet{&packet.Unknown{PacketID: 777, Payload: []byte{1, 2, 3}}, text, &packet.Transfer{Address: "a.test", Port: 1}} {
		frame, err := encodePacket(pk)
		if err != nil {
			t.Fatalf("encode %T: %v", pk, err)
		}
		frames = append(frames, frame)
	}
	malformed := append(bytes.Clone(frames[1]), 0xff)
	for _, frame := range [][]byte{frames[0], malformed, frames[1], frames[2]} {
		borrowed := bytes.Clone(frame)
		if err := conn.receive(borrowed); err != nil {
			t.Fatalf("receive: %v", err)
		}
		clear(borrowed)
	}
	conn.flushBatch()

	packets, err := conn.ReadBatchRaw(func(id uint32) bool { return id == packet.IDText })
	if err != nil {
		t.Fatalf("ReadBatchRaw: %v", err)
	}
	// A selected packet that fails to decode is still returned as received, with its decode error, so the
	// caller decides whether to pass it on. Every packet keeps its order and bytes.
	want := [][]byte{frames[0], malformed, frames[1], frames[2]}
	if len(packets) != len(want) {
		t.Fatalf("ReadBatchRaw returned %d packets, want %d", len(packets), len(want))
	}
	for i, raw := range packets {
		if !bytes.Equal(raw.Data, want[i]) {
			t.Fatalf("packet %d bytes = %x, want %x", i, raw.Data, want[i])
		}
		if wantDecoded := raw.ID == packet.IDText && i != 1; (raw.Decoded != nil) != wantDecoded {
			t.Fatalf("packet %d (ID %d) decoded = %v", i, raw.ID, raw.Decoded)
		}
		if (raw.DecodeErr != nil) != (i == 1) {
			t.Fatalf("packet %d decode error = %v", i, raw.DecodeErr)
		}
	}
	if got, ok := packets[2].Decoded[0].(*packet.Text); !ok || got.Message != text.Message || got.XUID != text.XUID {
		t.Fatalf("decoded Text = %#v", packets[2].Decoded)
	}
}

// A selected packet whose decode closes the connection ends the batch there, as ReadBatch does.
func TestReadBatchRawStopsWhenDecodeClosesTheConnection(t *testing.T) {
	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Close()
	conn.pool = conn.proto.Packets(false)
	conn.batchReading = true
	conn.loggedIn = true
	conn.disconnectOnInvalidPacket = true

	var frames [][]byte
	for _, pk := range []packet.Packet{&packet.SetTime{Time: 1}, &packet.Text{TextType: packet.TextTypeRaw, Message: "hi"}, &packet.SetTime{Time: 2}} {
		frame, err := encodePacket(pk)
		if err != nil {
			t.Fatalf("encode %T: %v", pk, err)
		}
		frames = append(frames, frame)
	}
	frames[1] = append(frames[1], 0xff)
	for _, frame := range frames {
		if err := conn.receive(bytes.Clone(frame)); err != nil {
			t.Fatalf("receive: %v", err)
		}
	}
	conn.flushBatch()

	packets, err := conn.ReadBatchRaw(func(id uint32) bool { return id == packet.IDText })
	if err != nil {
		t.Fatalf("ReadBatchRaw: %v", err)
	}
	if len(packets) != 1 || !bytes.Equal(packets[0].Data, frames[0]) {
		t.Fatalf("ReadBatchRaw returned %d packets, want only the one before the invalid packet", len(packets))
	}
	if conn.ctx.Err() == nil {
		t.Fatal("invalid packet did not close the connection")
	}
}

// A zero-value Conn rejects raw writes like decoded writes instead of panicking.
func TestWritePacketRawOnZeroConnIsClosed(t *testing.T) {
	if err := new(Conn).WritePacketRaw([]byte{1}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("WritePacketRaw error = %v, want %v", err, net.ErrClosed)
	}
	if n, err := new(Conn).Write([]byte{1}); n != 0 || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write = %d, %v, want 0, %v", n, err, net.ErrClosed)
	}
}

func TestReadBatchRawRequiresBatchReading(t *testing.T) {
	client, serverConn := net.Pipe()
	defer client.Close()
	defer serverConn.Close()

	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Close()
	if _, err := conn.ReadBatchRaw(nil); !errors.Is(err, errBatchReadingDisabled) {
		t.Fatalf("ReadBatchRaw error = %v, want %v", err, errBatchReadingDisabled)
	}
}

func TestWritePacketRawJoinsTheBufferedBatchUnchanged(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)

	// Subclient bits survive: the raw header is never re-encoded.
	raw := []byte{0xe2, 0x9c, 0x01, 9, 8, 7}
	registry, err := encodePacket(&packet.ItemRegistry{Items: []protocol.ItemEntry{{Name: "minecraft:shield", RuntimeID: 355}}})
	if err != nil {
		t.Fatalf("encode registry: %v", err)
	}
	before, err := encodePacket(&packet.SetTime{Time: 1})
	if err != nil {
		t.Fatalf("encode SetTime: %v", err)
	}
	batch := make(chan [][]byte, 1)
	go func() {
		packets, _ := packet.NewDecoder(peer).Decode()
		batch <- packets
	}()
	if err := conn.WritePacket(&packet.SetTime{Time: 1}); err != nil {
		t.Fatalf("WritePacket: %v", err)
	}
	if err := conn.WritePacketRaw(raw); err != nil {
		t.Fatalf("WritePacketRaw: %v", err)
	}
	// Write takes the same path but copies, as io.Writer must not retain its argument.
	written := bytes.Clone(registry)
	if n, err := conn.Write(written); n != len(written) || err != nil {
		t.Fatalf("Write = %d, %v, want %d, nil", n, err, len(written))
	}
	clear(written)
	if err := conn.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	got := <-batch
	if len(got) != 3 || !bytes.Equal(got[0], before) || !bytes.Equal(got[1], raw) || !bytes.Equal(got[2], registry) {
		t.Fatalf("wire batch = %x, want [%x %x %x]", got, before, raw, registry)
	}
	if id := conn.shieldID.Load(); id != 355 {
		t.Fatalf("shield ID after raw ItemRegistry = %d, want 355", id)
	}
	_ = conn.Close()
	if err := conn.WritePacketRaw(raw); err == nil {
		t.Fatal("WritePacketRaw after Close returned no error")
	}
	if n, err := conn.Write(raw); n != 0 || err == nil {
		t.Fatalf("Write after Close = %d, %v, want 0 and an error", n, err)
	}
}

// A raw write waiting for sendMu while the connection aborts is rejected, not observed or buffered.
func TestWritePacketRawRejectsAbortWhileWaiting(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	var observed atomic.Bool
	conn.packetFunc = func(packet.Header, []byte, net.Addr, net.Addr) { observed.Store(true) }

	// The only shutdown check runs after taking sendMu, so the write cannot pass it before the abort.
	conn.sendMu.Lock()
	done := make(chan error, 1)
	go func() { done <- conn.WritePacketRaw([]byte{0x09, 1}) }()
	_ = conn.Abort()
	conn.sendMu.Unlock()

	if err := <-done; err == nil {
		t.Fatal("WritePacketRaw returned no error after the connection aborted")
	}
	if observed.Load() {
		t.Fatal("WritePacketRaw observed a packet after the connection aborted")
	}
	conn.sendMu.Lock()
	n := len(conn.bufferedSend)
	conn.sendMu.Unlock()
	if n != 0 {
		t.Fatalf("WritePacketRaw buffered %d packets after the connection aborted", n)
	}
}

// A raw ItemRegistry sets the shield ID in the same sendMu hold that queues it, so the ID follows queue order.
func TestWritePacketRawShieldFollowsQueueOrder(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), DefaultProtocol, -1, false)
	defer conn.Abort()
	var want int32
	conn.packetFunc = func(packet.Header, []byte, net.Addr, net.Addr) {
		if conn.sendMu.TryLock() {
			conn.sendMu.Unlock()
			t.Error("raw write observed outside sendMu")
		}
		if got := conn.shieldID.Load(); got != want {
			t.Errorf("shield ID while observing = %d, want %d", got, want)
		}
	}
	for _, id := range []int16{355, 356} {
		frame, err := encodePacket(&packet.ItemRegistry{Items: []protocol.ItemEntry{{Name: "minecraft:shield", RuntimeID: id}}})
		if err != nil {
			t.Fatal(err)
		}
		want = int32(id)
		queued := len(conn.bufferedSend)
		if err := conn.WritePacketRaw(frame); err != nil {
			t.Fatalf("WritePacketRaw: %v", err)
		}
		if len(conn.bufferedSend) != queued+1 || !bytes.Equal(conn.bufferedSend[queued], frame) {
			t.Fatalf("registry %d not queued last", id)
		}
		if got := conn.shieldID.Load(); got != want {
			t.Fatalf("shield ID = %d, want %d", got, want)
		}
	}
}

// prefixedItemRegistry is an ItemRegistry whose wire layout differs from the latest protocol's.
type prefixedItemRegistry struct{ packet.ItemRegistry }

// Marshal writes the extra prefix before the registry payload.
func (pk *prefixedItemRegistry) Marshal(io protocol.IO) {
	var prefix uint8
	io.Uint8(&prefix)
	pk.ItemRegistry.Marshal(io)
}

// prefixedRegistryProtocol registers prefixedItemRegistry as its server ItemRegistry.
type prefixedRegistryProtocol struct{ Protocol }

// Packets replaces the server registry codec with the prefixed test codec.
func (p prefixedRegistryProtocol) Packets(listener bool) packet.Pool {
	pool := p.Protocol.Packets(listener)
	if !listener {
		pool[packet.IDItemRegistry] = func() packet.Packet { return &prefixedItemRegistry{} }
	}
	return pool
}

// ConvertToLatest unwraps the test registry into its latest-protocol form.
func (p prefixedRegistryProtocol) ConvertToLatest(pk packet.Packet, conn *Conn) []packet.Packet {
	if registry, ok := pk.(*prefixedItemRegistry); ok {
		return []packet.Packet{&registry.ItemRegistry}
	}
	return p.Protocol.ConvertToLatest(pk, conn)
}

// A raw ItemRegistry is read with the active protocol's layout, not the latest one.
func TestWritePacketRawDecodesRegistryWithActiveProtocol(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	conn := newConn(client, nil, slog.New(internal.DiscardHandler{}), prefixedRegistryProtocol{DefaultProtocol}, -1, false)
	defer conn.Abort()
	frame, err := encodePacket(&prefixedItemRegistry{packet.ItemRegistry{Items: []protocol.ItemEntry{{Name: "minecraft:shield", RuntimeID: 355}}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.WritePacketRaw(frame); err != nil {
		t.Fatal(err)
	}
	if got := conn.shieldID.Load(); got != 355 {
		t.Fatalf("shield ID after an active-protocol registry = %d, want 355", got)
	}
}

// A disconnect reason without text reaches the player as a bare number.
func TestDisconnectReasonsHaveText(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "protocol/packet/disconnect.go", nil, 0)
	if err != nil {
		t.Fatalf("parse disconnect reasons: %v", err)
	}
	// Imports are not resolved: constant values do not depend on them.
	info := &types.Info{Defs: map[*ast.Ident]types.Object{}}
	_, _ = (&types.Config{Error: func(error) {}}).Check("packet", fset, []*ast.File{file}, info)
	found := 0
	for ident, object := range info.Defs {
		reason, ok := object.(*types.Const)
		if !ok || !strings.HasPrefix(ident.Name, "DisconnectReason") {
			continue
		}
		found++
		value, _ := constant.Int64Val(reason.Val())
		if disconnectReasons[int32(value)] == "" {
			t.Errorf("%s (%d) has no text in disconnectReasons", ident.Name, value)
		}
	}
	if found == 0 {
		t.Fatal("found no disconnect reasons")
	}
}

func TestHiveRegexMatchesHiveServerAddresses(t *testing.T) {
	for _, tc := range []struct {
		address string
		want    bool
	}{
		{"geo.hivebedrock.network:19132", true},
		{"nethernet.playhive.com:19132", true},
		{"https://nethernet.playhive.com:19132:19132", true},
		{"http://playhive.com:19132", true},
		{"NetherNet.PlayHive.com:19132", true},
		{"geo.hivebedrock.network.:19132", true},
		{"notplayhive.com:19132", false},
		{"playhive.com.example.org:19132", false},
		{"https://example.org/playhive.com:19132", false},
		{"donutsmp.net:19132", false},
	} {
		if got := hiveRegex.MatchString(tc.address); got != tc.want {
			t.Errorf("hiveRegex.MatchString(%q) = %v, want %v", tc.address, got, tc.want)
		}
	}
}
