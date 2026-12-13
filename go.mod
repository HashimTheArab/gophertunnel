module github.com/sandertv/gophertunnel

go 1.26.1

require (
	github.com/cespare/xxhash/v2 v2.3.0
	github.com/coder/websocket v1.8.14
	github.com/coreos/go-oidc/v3 v3.17.0
	github.com/creachadair/jrpc2 v1.3.5
	github.com/df-mc/go-nethernet v1.0.27-0.20261104184408-4c06b550759d
	github.com/df-mc/go-playfab/v2 v2.0.3
	github.com/df-mc/go-xsapi/v2 v2.0.4-0.20261012072832-90ce120e31cd
	github.com/df-mc/jsonc v1.0.5
	github.com/go-gl/mathgl v1.1.0
	github.com/go-jose/go-jose/v4 v4.1.4
	github.com/google/uuid v1.6.0
	github.com/klauspost/compress v1.20.5
	github.com/pelletier/go-toml v1.9.5
	github.com/pion/webrtc/v5 v5.0.0-rc.5
	github.com/sandertv/go-raknet v1.15.2-0.20260705184311-0d1fd09e2cf6
	github.com/wlynxg/anet v0.0.5
	golang.org/x/exp v0.0.0-20260611194520-c48552f49976
	golang.org/x/net v0.50.0
	golang.org/x/oauth2 v0.36.0
	golang.org/x/sync v0.21.0
	golang.org/x/sys v0.41.0
	golang.org/x/text v0.35.0
)

require (
	github.com/andreburgaud/crypt2go v1.8.0 // indirect
	github.com/cenkalti/backoff/v7 v7.0.0 // indirect
	github.com/creachadair/mds v0.26.1 // indirect
	github.com/pion/datachannel v1.6.4 // indirect
	github.com/pion/dtls/v4 v4.0.3 // indirect
	github.com/pion/ice/v5 v5.0.0-rc.11 // indirect
	github.com/pion/interceptor v1.0.0-rc.1 // indirect
	github.com/pion/logging v0.2.4 // indirect
	github.com/pion/mdns/v2 v2.2.2 // indirect
	github.com/pion/randutil v0.1.0 // indirect
	github.com/pion/rtcp v1.2.20 // indirect
	github.com/pion/rtp v1.10.6 // indirect
	github.com/pion/sctp v1.12.1 // indirect
	github.com/pion/sdp/v3 v3.0.20 // indirect
	github.com/pion/srtp/v3 v3.1.3 // indirect
	github.com/pion/stun/v5 v5.0.0-rc.4 // indirect
	github.com/pion/transport/v5 v5.1.6 // indirect
	github.com/pion/turn/v6 v6.0.0-rc.2 // indirect
	golang.org/x/crypto v0.48.0 // indirect
	golang.org/x/image v0.21.0 // indirect
	golang.org/x/time v0.14.0 // indirect
)

replace github.com/sandertv/go-raknet => github.com/hashimthearab/go-raknet v1.15.1-0.20261108113906-d4f2a990a702

replace github.com/df-mc/go-nethernet => github.com/hashimthearab/go-nethernet v0.0.0-20261213183530-6c426dac2988

replace github.com/pion/dtls/v4 => github.com/lunar-bedrock/dtls/v4 v4.0.3-0.20261213183133-ba62b78c9d9f

replace github.com/pion/turn/v6 => github.com/lunar-bedrock/turn/v6 v6.0.0-20261213182449-0896bbe69f22

replace github.com/pion/ice/v5 => github.com/lunar-bedrock/ice/v5 v5.0.0-20261213183133-1b0862d5f179

replace github.com/pion/webrtc/v5 => github.com/lunar-bedrock/webrtc/v5 v5.0.0-20261213183443-e7776f1df48b

replace github.com/pion/sctp => github.com/lunar-bedrock/sctp v1.12.2-0.20261213055653-bf1bba54f4eb
