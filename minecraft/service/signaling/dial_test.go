package signaling

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"github.com/sandertv/gophertunnel/minecraft/service"
)

func TestDialContextLogsServiceVersion(t *testing.T) {
	const serviceVersion = "2026.07.16.1"

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Service-Version", serviceVersion)
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Errorf("accept websocket: %v", err)
			return
		}
		defer conn.CloseNow()
		_, _, _ = conn.Read(context.Background())
	}))
	defer server.Close()

	serviceURI, err := url.Parse("ws" + strings.TrimPrefix(server.URL, "http"))
	if err != nil {
		t.Fatalf("parse service URL: %v", err)
	}

	var logs bytes.Buffer
	conn, err := (Dialer{
		Environment: staticConfigurationProvider{configuration: &Configuration{
			ServiceURI:    serviceURI,
			PingFrequency: time.Hour,
		}},
		Log: slog.New(slog.NewJSONHandler(&logs, nil)),
	}).DialContext(context.Background(), staticTokenSource{token: &service.Token{
		AuthorizationHeader: "test-token",
		Claims: service.Claims{
			PlayerMessagingID: uuid.New(),
		},
	}})
	if err != nil {
		t.Fatalf("dial signaling service: %v", err)
	}
	defer conn.Close()

	var entry map[string]any
	if err := json.NewDecoder(&logs).Decode(&entry); err != nil {
		t.Fatalf("decode log entry: %v", err)
	}
	if got := entry["msg"]; got != "connected to signaling service" {
		t.Fatalf("log message = %v, want connected to signaling service", got)
	}
	if got := entry["transport"]; got != "jsonrpc" {
		t.Fatalf("transport = %v, want jsonrpc", got)
	}
	if got := entry["service_version"]; got != serviceVersion {
		t.Fatalf("service_version = %v, want %s", got, serviceVersion)
	}
}

type staticConfigurationProvider struct {
	configuration *Configuration
}

func (p staticConfigurationProvider) Configuration(context.Context, *http.Client, service.TokenSource) (*Configuration, error) {
	return p.configuration, nil
}

type staticTokenSource struct {
	token *service.Token
}

func (s staticTokenSource) ServiceToken(context.Context) (*service.Token, error) {
	return s.token, nil
}

// TURN credentials are requested as soon as the Conn connects, before any dial asks for them.
func TestDialContextRequestsCredentialsOnConnect(t *testing.T) {
	methods := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Errorf("accept websocket: %v", err)
			return
		}
		defer conn.CloseNow()
		_, frame, err := conn.Read(context.Background())
		if err != nil {
			return
		}
		var request struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(frame, &request)
		methods <- request.Method
		_, _, _ = conn.Read(context.Background())
	}))
	defer server.Close()

	serviceURI, err := url.Parse("ws" + strings.TrimPrefix(server.URL, "http"))
	if err != nil {
		t.Fatalf("parse service URL: %v", err)
	}
	conn, err := (Dialer{
		Environment: staticConfigurationProvider{configuration: &Configuration{
			ServiceURI:    serviceURI,
			PingFrequency: time.Hour,
		}},
		Log: slog.New(slog.DiscardHandler),
	}).DialContext(context.Background(), staticTokenSource{token: &service.Token{
		AuthorizationHeader: "test-token",
		Claims:              service.Claims{PlayerMessagingID: uuid.New()},
	}})
	if err != nil {
		t.Fatalf("dial messaging service: %v", err)
	}
	defer conn.Close()

	select {
	case got := <-methods:
		if got != MethodSignalingCredentials {
			t.Fatalf("first request = %q, want %q", got, MethodSignalingCredentials)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no TURN request after connecting")
	}
}

// Server messages can carry identifiers and secrets, so logs name only the method and the cause.
func TestServerMessageContentsAreNotLogged(t *testing.T) {
	const secret = "sensitive"
	inner := func(id, message string) string {
		return `{"jsonrpc":"2.0","id":` + id + `,"method":"` + MethodSignalingReceiveMessage + `","params":{"From":"` + uuid.NewString() +
			`","Id":"` + uuid.NewString() + `","Message":` + strconv.Quote(message) + `}}`
	}
	frames := []string{
		`{"jsonrpc":"2.0","method":"Test_Notification_v1_0","params":{"key":"` + secret + `"}}`,
		`{"jsonrpc":"2.0","id":901,"method":"Test_Invite_v1_0","params":{"key":"` + secret + `"}}`,
		`{"jsonrpc":"2.0","id":902,"method":"` + MethodSignalingReceiveMessage + `","params":{"From":"` + secret + `"}}`,
		inner("903", `{"jsonrpc":"2.0","method":"`+secret+`"}`),
		// A UUID decode error quotes the first nine characters of a value this long.
		inner("904", `{"jsonrpc":"2.0","method":"`+MethodSignalingDeliveryNotification+`","params":{"messageId":"`+
			secret+strings.Repeat("0", 36)+`"}}`),
	}
	replies := make(chan []byte, len(frames))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Errorf("accept websocket: %v", err)
			return
		}
		defer conn.CloseNow()
		for _, frame := range frames {
			if err := conn.Write(context.Background(), websocket.MessageText, []byte(frame)); err != nil {
				t.Errorf("write frame: %v", err)
				return
			}
		}
		for {
			_, frame, err := conn.Read(context.Background())
			if err != nil {
				return
			}
			if !strings.Contains(string(frame), `"method"`) {
				replies <- frame
			}
		}
	}))
	defer server.Close()

	serviceURI, err := url.Parse("ws" + strings.TrimPrefix(server.URL, "http"))
	if err != nil {
		t.Fatalf("parse service URL: %v", err)
	}
	var logs bytes.Buffer
	conn, err := (Dialer{
		Environment: staticConfigurationProvider{configuration: &Configuration{
			ServiceURI:    serviceURI,
			PingFrequency: time.Hour,
		}},
		Log: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}).DialContext(context.Background(), staticTokenSource{token: &service.Token{
		AuthorizationHeader: "test-token",
		Claims:              service.Claims{PlayerMessagingID: uuid.New()},
	}})
	if err != nil {
		t.Fatalf("dial signaling service: %v", err)
	}
	pending := map[int]bool{901: true, 902: true, 903: true, 904: true}
	for len(pending) > 0 {
		select {
		case reply := <-replies:
			var response struct {
				ID     int             `json:"id"`
				Result json.RawMessage `json:"result"`
			}
			if err := json.Unmarshal(reply, &response); err != nil || !pending[response.ID] || string(response.Result) != "null" {
				t.Fatalf("reply = %s, want one null result for each of %v", reply, pending)
			}
			delete(pending, response.ID)
		case <-time.After(5 * time.Second):
			t.Fatal("no reply to a server message")
		}
	}
	// Close waits for the client's goroutines, so nothing writes to logs afterwards.
	_ = conn.Close()

	got := logs.String()
	for _, leak := range []string{secret, "src=jrpc2"} {
		if strings.Contains(got, leak) {
			t.Errorf("logs contain %q:\n%s", leak, got)
		}
	}
	for _, line := range []string{
		`level=DEBUG msg="ignoring unknown server notification" method=Test_Notification_v1_0`,
		`level=DEBUG msg="ignoring unknown server message" method=Test_Invite_v1_0`,
		`request.method=` + MethodSignalingReceiveMessage + ` error="decode parameters: [-32602] invalid parameters"`,
		`request.method=` + MethodSignalingReceiveMessage + ` error="unknown inner request method"`,
		`request.method=` + MethodSignalingReceiveMessage + ` error="invalid delivery notification parameters"`,
	} {
		if !strings.Contains(got, line) {
			t.Errorf("logs lack %q:\n%s", line, got)
		}
	}
	if n := strings.Count(got, "level=ERROR"); n != 3 {
		t.Errorf("%d errors logged, want 3:\n%s", n, got)
	}
}

func TestPanicCause(t *testing.T) {
	var runtimeErr any
	func() {
		defer func() { runtimeErr = recover() }()
		var m map[string]int
		m["key"] = 1
	}()
	for want, v := range map[string]any{
		"assignment to entry in nil map": runtimeErr,
		"<nil>":                          (*runtime.TypeAssertionError)(nil),
		"string":                         "sensitive",
		"*errors.errorString":            errors.New("sensitive"),
	} {
		if got := panicCause(v); got != want {
			t.Errorf("panicCause() = %q, want %q", got, want)
		}
	}
}
