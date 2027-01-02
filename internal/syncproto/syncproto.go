// Package syncproto is the Admin to Bridge WebSocket protocol.
// The state and status payloads are the DesiredState and BridgeStatus schemas
// in api/openapi.yaml, so the WebSocket and the polling fallback carry the same JSON.
package syncproto

import (
	"encoding/json"
	"fmt"
	"time"
)

// MaxLANPrefixes caps the LAN prefixes a Bridge reports and Admin keeps.
const MaxLANPrefixes = 16

// Version is bumped for incompatible protocol changes; Admin rejects others.
// 2: ML-KEM keys and PSK ciphertexts; Admin refuses version 1 Bridges at hello.
// 3: peer kinds, Remote bridges and their desired state; Admin refuses version 2 nodes at hello.
const Version = 3

// WireGuard MTU bounds, shared by Admin's validation and the Bridge's.
const (
	MinMTU = 1280
	MaxMTU = 1500
)

// WSPath is relative to the Admin origin.
const WSPath = "/api/v1/bridge/ws"

const (
	TypeHello  = "hello"  // Bridge to Admin, first frame
	TypeStatus = "status" // Bridge to Admin
	TypeState  = "state"  // Admin to Bridge: the full desired state
	TypeError  = "error"  // Admin to Bridge, before it closes
)

type Envelope struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data,omitempty"`
}

type InstallMode string

const (
	InstallModeUnknown  InstallMode = ""
	InstallModeNative   InstallMode = "native"
	InstallModeDocker   InstallMode = "docker"
	InstallModeOpenWRT  InstallMode = "openwrt"
	InstallModeOPNsense InstallMode = "opnsense"
)

func ParseInstallMode(s string) InstallMode {
	switch m := InstallMode(s); m {
	case InstallModeNative, InstallModeDocker, InstallModeOpenWRT, InstallModeOPNsense:
		return m
	default:
		return InstallModeUnknown
	}
}

func (m *InstallMode) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	*m = ParseInstallMode(s)
	return nil
}

type Hello struct {
	BridgeVersion   string      `json:"bridge_version"`
	ProtocolVersion int         `json:"protocol_version"`
	InstallMode     InstallMode `json:"install_mode,omitempty"`
	// HostName is the Bridge machine's host name; empty when unknown.
	HostName string `json:"host_name,omitempty"`
}

type Error struct {
	Message string `json:"message"`
}

// Status mirrors the BridgeStatus schema.
type Status struct {
	PublicKey string `json:"public_key"`
	// KEMPublicKey is the Bridge's base64 ML-KEM-768 public key; omitted keeps the last reported one.
	KEMPublicKey string       `json:"kem_public_key,omitempty"`
	ListenPort   int          `json:"listen_port"`
	SentAt       time.Time    `json:"sent_at"`
	Peers        []PeerStatus `json:"peers"`
	// LANPrefixes are the networks on the host bridge, e.g. 192.168.1.0/24.
	LANPrefixes []string `json:"lan_prefixes,omitempty"`
	// BridgeVersion is bare semver; omitted when unknown.
	BridgeVersion string      `json:"bridge_version,omitempty"`
	InstallMode   InstallMode `json:"install_mode,omitempty"`
	HostName      string      `json:"host_name,omitempty"`
	// PSKCiphertext is a Remote bridge's ML-KEM ciphertext for the Bridge key PSKBridgeKEMPublicKey; Admin relays it to the Bridge.
	PSKCiphertext         string `json:"psk_ciphertext,omitempty"`
	PSKBridgeKEMPublicKey string `json:"psk_bridge_kem_public_key,omitempty"`
	// LoopDetected is a Remote bridge's: it hears loop guard beacons on its LAN and has paused its tunnel port.
	LoopDetected bool `json:"loop_detected,omitempty"`
	// DHCPServers are the DHCP servers a Remote bridge saw on its LAN recently; LocalBlockDHCP is its own config turning blocking on.
	DHCPServers    []DHCPServer `json:"dhcp_servers,omitempty"`
	LocalBlockDHCP bool         `json:"local_block_dhcp,omitempty"`
}

// MaxDHCPServers caps the DHCP servers a Remote bridge reports and Admin keeps.
const MaxDHCPServers = 16

// DHCPServer mirrors the DhcpServer schema.
type DHCPServer struct {
	IP        string    `json:"ip"`
	MAC       string    `json:"mac"`
	LastOffer time.Time `json:"last_offer"`
}

type PeerStatus struct {
	PublicKey     string     `json:"public_key"`
	LastHandshake *time.Time `json:"last_handshake,omitempty"`
	RxBytes       uint64     `json:"rx_bytes"`
	TxBytes       uint64     `json:"tx_bytes"`
	Endpoint      string     `json:"endpoint,omitempty"` // IP only; absent when unknown
	Probe         *Probe     `json:"probe,omitempty"`    // absent when the peer was not probed
	// LoopDetected is the Bridge's: this Remote bridge's tunnel brought the Bridge's own beacon back to its LAN.
	LoopDetected bool `json:"loop_detected,omitempty"`
}

// Probe mirrors the PeerProbe schema: one status interval of Latency probes, RTTs in ms.
type Probe struct {
	RttMin float64 `json:"rtt_min,omitempty"`
	RttAvg float64 `json:"rtt_avg,omitempty"`
	RttMax float64 `json:"rtt_max,omitempty"`
	Sent   int     `json:"sent"`
	Lost   int     `json:"lost"`
}

// ConnectedWithin is how recent a handshake makes a Device Connected (GLOSSARY).
const ConnectedWithin = 3 * time.Minute

// Frame encodes a typed frame.
func Frame(typ string, data any) ([]byte, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	return json.Marshal(Envelope{Type: typ, Data: raw})
}

// Decode splits a frame into its type and payload.
func Decode(b []byte) (Envelope, error) {
	var e Envelope
	if err := json.Unmarshal(b, &e); err != nil {
		return Envelope{}, fmt.Errorf("bad frame: %w", err)
	}
	return e, nil
}

// Unsupported is the message sent for a protocol version this side does not speak.
func Unsupported(got int) string {
	return fmt.Sprintf("unsupported protocol version %d: this Admin speaks version %d; upgrade or downgrade the Bridge to match", got, Version)
}
