package login

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

func TestClientDataEditorConnectionFieldsDecode(t *testing.T) {
	var data ClientData
	if err := json.Unmarshal([]byte(`{"ClientIsEditorCapable":true,"ClientEditorConnectionIntent":2}`), &data); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}

	if !data.ClientIsEditorCapable {
		t.Fatal("ClientIsEditorCapable = false, want true")
	}
	if got := data.ClientEditorConnectionIntent; got != 2 {
		t.Fatalf("ClientEditorConnectionIntent = %d, want 2", got)
	}
}

func TestClientDataOmitsEmptyPartyClaims(t *testing.T) {
	encoded, err := json.Marshal(ClientData{})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatalf("Unmarshal fields: %v", err)
	}
	for _, field := range []string{"PartyId", "IsPartyLeader"} {
		if _, ok := fields[field]; ok {
			t.Fatalf("empty client data includes %s", field)
		}
	}
}

func TestClientDataClaimOrderMatchesVanilla(t *testing.T) {
	encoded, err := json.Marshal(ClientData{})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	got := jsonObjectKeys(t, encoded)
	want := []string{
		"AnimatedImageData",
		"ArmSize",
		"CapeData",
		"CapeId",
		"CapeImageHeight",
		"CapeImageWidth",
		"CapeOnClassicSkin",
		"ClientEditorConnectionIntent",
		"ClientIsEditorCapable",
		"ClientRandomId",
		"CompatibleWithClientSideChunkGen",
		"CurrentInputMode",
		"DefaultInputMode",
		"DeviceId",
		"DeviceModel",
		"DeviceOS",
		"FilterProfanity",
		"GameVersion",
		"GraphicsMode",
		"GuiScale",
		"LanguageCode",
		"MaxViewDistance",
		"MemoryTier",
		"OverrideSkin",
		"PersonaPieces",
		"PersonaSkin",
		"PieceTintColors",
		"PlatformOfflineId",
		"PlatformOnlineId",
		"PlatformType",
		"PremiumSkin",
		"SelfSignedId",
		"ServerAddress",
		"SkinAnimationData",
		"SkinColor",
		"SkinData",
		"SkinGeometryData",
		"SkinGeometryDataEngineVersion",
		"SkinId",
		"SkinImageHeight",
		"SkinImageWidth",
		"SkinResourcePatch",
		"ThirdPartyName",
		"TrustedSkin",
		"UIProfile",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("client data claim order:\n got %v\nwant %v", got, want)
	}
}

func TestClientDataPreservesDecodedClaimPresenceOrderAndUnknownFields(t *testing.T) {
	input := []byte(`{"GameVersion":"1.26.33","FutureClientClaim":{"enabled":true},"DeviceOS":1}`)
	var data ClientData
	if err := json.Unmarshal(input, &data); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if !bytes.Equal(encoded, input) {
		t.Fatalf("re-encoded client data:\n got %s\nwant %s", encoded, input)
	}
}

func TestClientDataAppendsNewOptionalClaimAfterDecodedClaims(t *testing.T) {
	var data ClientData
	if err := json.Unmarshal([]byte(`{"GameVersion":"1.26.33"}`), &data); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	data.Nonce = "friend-world-nonce"
	encoded, err := json.Marshal(data)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if got, want := string(encoded), `{"GameVersion":"1.26.33","Nonce":"friend-world-nonce"}`; got != want {
		t.Fatalf("re-encoded client data = %s, want %s", got, want)
	}
}

func jsonObjectKeys(t *testing.T, data []byte) []string {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil {
		t.Fatalf("read object start: %v", err)
	}
	if token != json.Delim('{') {
		t.Fatalf("first token = %v, want object start", token)
	}
	var keys []string
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			t.Fatalf("read object key: %v", err)
		}
		keys = append(keys, token.(string))
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			t.Fatalf("read %s value: %v", keys[len(keys)-1], err)
		}
	}
	return keys
}

// SplitServerAddress reads both NetherNet URL forms and plain addresses, and rejects a LAN NetherNet join's ":0".
func TestSplitServerAddress(t *testing.T) {
	for _, tc := range []struct {
		in   string
		host string
		port uint16
		ok   bool
	}{
		{in: "play.example.com:19132", host: "play.example.com", port: 19132, ok: true},
		{in: "[::1]:19133", host: "::1", port: 19133, ok: true},
		{in: "http://127.0.0.1:19132", host: "127.0.0.1", port: 19132, ok: true},
		{in: "http://127.0.0.1:19132:19132", host: "127.0.0.1", port: 19132, ok: true},
		{in: "https://play.example.com:443:443", host: "play.example.com", port: 443, ok: true},
		{in: "https://play.example.com:443:19132", host: "play.example.com", port: 19132, ok: true},
		{in: "https://play.example.com:443:x"},
		{in: "https://[::1]:19133", host: "::1", port: 19133, ok: true},
		{in: ":0"},
		{in: ""},
		{in: "play.example.com"},
		{in: "play.example.com:0"},
		{in: "https://play.example.com"},
	} {
		host, port, ok := SplitServerAddress(tc.in)
		if host != tc.host || port != tc.port || ok != tc.ok {
			t.Errorf("SplitServerAddress(%q) = %q, %d, %v; want %q, %d, %v", tc.in, host, port, ok, tc.host, tc.port, tc.ok)
		}
	}
}

func TestClientDataValidateServerAddress(t *testing.T) {
	for _, tc := range []struct {
		address string
		valid   bool
	}{
		{address: "127.0.0.1:19132", valid: true},
		{address: "https://play.example.com:19132", valid: true},
		{address: "https://play.example.com:443:443", valid: true},
		{address: "https://play.example.com:443:19132", valid: true},
		{address: "https://play.example.com:443:65535", valid: true},
		{address: "https://play.example.com:443:x", valid: false},
		{address: "https://play.example.com:443:65536", valid: false},
		{address: "https://play.example.com:443:0", valid: false},
		{address: "https://play.example.com:443:", valid: false},
		{address: "ftp://play.example.com:443:19132", valid: false},
	} {
		data := ClientData{DeviceOS: 1, GameVersion: "1.26.70", LanguageCode: "en_US", SkinID: "skin", ThirdPartyName: "Steve", ServerAddress: tc.address}
		if err := data.Validate(); (err == nil) != tc.valid {
			t.Errorf("Validate() with ServerAddress %q = %v, want valid %v", tc.address, err, tc.valid)
		}
	}
}

func TestClientDataValidateAcceptsUnregisteredLanguageCode(t *testing.T) {
	for _, code := range []string{"en_US", "cz_CZ"} {
		data := ClientData{DeviceOS: 1, GameVersion: "1.26.70", LanguageCode: code, SkinID: "skin", ThirdPartyName: "Steve"}
		if err := data.Validate(); err != nil {
			t.Errorf("Validate() with LanguageCode %q = %v, want nil", code, err)
		}
	}
}
