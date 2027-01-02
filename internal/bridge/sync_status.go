package bridge

import (
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/syncproto"
	"github.com/applied-chaos/lanroam/internal/version"
)

func (s *Syncer) hello() syncproto.Hello {
	return syncproto.Hello{BridgeVersion: version.Bare(s.cfg.Version), ProtocolVersion: s.cfg.ProtocolVersion, InstallMode: s.cfg.InstallMode, HostName: s.cfg.HostName}
}

func (s *Syncer) status() syncproto.Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := syncproto.Status{ListenPort: s.cfg.Config.ListenPort, PublicKey: s.cfg.Config.PrivateKey.PublicKey().String(), KEMPublicKey: s.cfg.KEMPublicKey, SentAt: time.Now().UTC(), Peers: []syncproto.PeerStatus{},
		BridgeVersion: statusVersion(s.cfg.Version), InstallMode: s.cfg.InstallMode, HostName: s.cfg.HostName,
		PSKCiphertext: s.remotePSKOffer.ciphertext, PSKBridgeKEMPublicKey: s.remotePSKOffer.bridgeKEM, LoopDetected: s.cfg.Loop != nil && s.cfg.Loop.Detected()}
	if s.last != nil && s.last.Remote != nil {
		st.LocalBlockDHCP = s.cfg.Config.BlockDHCP
		if s.cfg.DHCP != nil {
			st.DHCPServers = s.cfg.DHCP.Servers(time.Now())
		}
	}
	cur, err := s.cfg.Kernel.Current()
	if err != nil {
		s.log.Warn("status: reading kernel state failed", "err", err)
		return st
	}
	st.LANPrefixes = LANPrefixes(cur.LAN)
	probes := s.probes.drain()
	remoteVNIs, looped := map[wgtypes.Key]int{}, map[int]bool{}
	if s.cfg.Loop != nil && s.last != nil {
		looped = s.cfg.Loop.LoopedTunnels()
		for _, p := range s.last.Peers {
			if l, ok := p.Link.(RemoteBridgeLink); ok {
				remoteVNIs[p.Key] = l.VNI
			}
		}
	}
	for k, p := range cur.Peers {
		ps := syncproto.PeerStatus{PublicKey: k.String(), RxBytes: p.Rx, TxBytes: p.Tx}
		if !p.LastHandshake.IsZero() {
			t := p.LastHandshake.UTC()
			ps.LastHandshake = &t
		}
		if p.Endpoint.IsValid() {
			ps.Endpoint = p.Endpoint.Addr().String()
		}
		ps.Probe = probes[k]
		if vni, ok := remoteVNIs[k]; ok {
			ps.LoopDetected = looped[vni]
		}
		st.Peers = append(st.Peers, ps)
	}
	return st
}

// statusVersion is the bare version for Status, or empty (omitted) for builds such as "dev" or "develop".
func statusVersion(v string) string {
	if version.Valid(v) {
		return version.Bare(v)
	}
	return ""
}
