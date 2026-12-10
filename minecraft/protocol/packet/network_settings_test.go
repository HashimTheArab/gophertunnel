package packet

import (
	"bytes"
	"testing"

	"github.com/sandertv/gophertunnel/minecraft/protocol"
)

func TestNetworkSettingsDecodesPayloadWithoutRecoveryProfile(t *testing.T) {
	t.Parallel()

	wire := []byte{0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	var pk NetworkSettings
	pk.SCTPRecoveryProfile = SCTPRecoveryProfileFast
	pk.Marshal(protocol.NewReader(bytes.NewBuffer(wire), 0, true))
	if pk.CompressionThreshold != 1 || pk.SCTPRecoveryProfile != SCTPRecoveryProfileDefault {
		t.Fatalf("decoded %+v", pk)
	}
}

func TestNetworkSettingsRoundTripsRecoveryProfile(t *testing.T) {
	t.Parallel()

	sent := NetworkSettings{CompressionThreshold: 256, CompressionAlgorithm: CompressionAlgorithmSnappy, SCTPRecoveryProfile: SCTPRecoveryProfileBalanced}
	buf := new(bytes.Buffer)
	sent.Marshal(protocol.NewWriter(buf, 0))
	if buf.Len() != 11 {
		t.Fatalf("encoded %d bytes, want 11", buf.Len())
	}
	var got NetworkSettings
	got.Marshal(protocol.NewReader(buf, 0, true))
	if got != sent {
		t.Fatalf("decoded %+v, want %+v", got, sent)
	}
}
