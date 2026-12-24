package daemon

import (
	"net"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/applied-chaos/lanroam/internal/ipc"
)

type diagBundle struct {
	Version  string        `json:"version"`
	OS       string        `json:"os"`
	Arch     string        `json:"arch"`
	Time     time.Time     `json:"time"`
	Networks []diagNetwork `json:"networks"`
	Journal  []diagOp      `json:"pending_journal"`
	Redacted []string      `json:"redacted"`
	Driver   *diagDriver   `json:"network_driver,omitempty"`
}

type diagDriver struct {
	Version string `json:"version,omitempty"`
	Tested  bool   `json:"tested"`
	Error   string `json:"error,omitempty"`
}

type diagNetwork struct {
	ipc.NetworkInfo
	Endpoint  string `json:"endpoint"`
	MTU       int    `json:"mtu"`
	Keepalive int    `json:"keepalive"`
}

// diagOp is a pending journal op without its Args, which carry the Bridge endpoint and the physical gateway.
type diagOp struct {
	Kind    string `json:"kind"`
	Network string `json:"network,omitempty"`
}

// diag builds a support bundle with keys, tokens, the Bridge endpoint and journal arguments left out.
func (d *Daemon) diag() (diagBundle, error) {
	recs, err := d.store.List()
	if err != nil {
		return diagBundle{}, err
	}
	b := diagBundle{
		Version: d.cfg.Version, OS: runtime.GOOS, Arch: runtime.GOARCH, Time: time.Now().UTC(),
		Redacted: []string{"private keys", "refresh and access tokens", "bridge endpoint address", "journal arguments"},
	}
	if r, ok := d.cfg.OS.(DriverReporter); ok {
		v, tested, err := r.NetworkDriver()
		b.Driver = &diagDriver{Version: v, Tested: tested}
		if err != nil {
			b.Driver.Error = err.Error()
		}
	}
	for _, op := range d.journal.Pending() {
		b.Journal = append(b.Journal, diagOp{Kind: op.Kind, Network: op.Network})
	}
	for _, r := range recs {
		port := ""
		if _, p, err := net.SplitHostPort(r.Profile.Endpoint); err == nil {
			port = p
		}
		b.Networks = append(b.Networks, diagNetwork{
			NetworkInfo: d.info(r), Endpoint: "<redacted>:" + port, MTU: r.Profile.MTU, Keepalive: r.Profile.Keepalive,
		})
	}
	slices.SortFunc(b.Networks, func(a, c diagNetwork) int { return strings.Compare(a.NetworkID, c.NetworkID) })
	return b, nil
}
