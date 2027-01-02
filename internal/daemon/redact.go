package daemon

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/applied-chaos/lanroam/internal/ipc"
)

const redacted = "<redacted>"

var (
	ipv6Text = regexp.MustCompile(`[0-9A-Fa-f]*:[0-9A-Fa-f]*:[0-9A-Fa-f:.]*`)
	ipv4Text = regexp.MustCompile(`\d{1,3}(\.\d{1,3}){3}`)
	nameText = regexp.MustCompile(`[A-Za-z0-9.-]+`)
)

type bridgeAddresses struct {
	addrs map[netip.Addr]bool
	names []string
}

func (b *bridgeAddresses) add(host string) {
	if a, err := netip.ParseAddr(host); err == nil {
		b.addrs[a.Unmap().WithZone("")] = true
		return
	}
	if host = strings.TrimSuffix(host, "."); host != "" {
		b.names = append(b.names, host)
	}
}

func (b *bridgeAddresses) addEndpoint(endpoint string) {
	if host, _, err := net.SplitHostPort(endpoint); err == nil {
		b.add(host)
	}
}

func (b *bridgeAddresses) hostRoute(dest netip.Prefix) bool {
	return dest.IsSingleIP() && b.addrs[dest.Addr().Unmap()]
}

func (b *bridgeAddresses) mask(s string) string {
	s = maskAddrs(s, func(a netip.Addr) bool { return b.addrs[a] })
	return nameText.ReplaceAllStringFunc(s, func(m string) string {
		word := strings.TrimRight(m, ".")
		if slices.ContainsFunc(b.names, func(n string) bool { return strings.EqualFold(n, word) }) {
			return redacted + m[len(word):]
		}
		return m
	})
}

func maskAddrs(s string, hide func(netip.Addr) bool) string {
	replace := func(m string) string {
		core := strings.TrimRight(m, ".")
		// A label or a port may be glued on with colons, so every run between them is tried, longest first.
		for start := 0; start < len(core); start++ {
			if start > 0 && core[start-1] != ':' {
				continue
			}
			for end := len(core); end > start; end-- {
				if end < len(core) && core[end] != ':' {
					continue
				}
				if a, err := netip.ParseAddr(core[start:end]); err == nil && hide(a.Unmap()) {
					return strings.Replace(m, core[start:end], redacted, 1)
				}
			}
		}
		return m
	}
	return ipv4Text.ReplaceAllStringFunc(ipv6Text.ReplaceAllStringFunc(s, replace), replace)
}

func maskAllAddrs(s string) string {
	return maskAddrs(s, func(netip.Addr) bool { return true })
}

// scrub masks the Bridge in every string value of v's JSON form, so a field added later is covered too. It leaves keys
// alone, since a Bridge may be named like one.
func (b *bridgeAddresses) scrub(v any) (json.RawMessage, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out bytes.Buffer
	if err := b.maskValue(dec, &out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// maskValue copies the next value of dec to out with its strings masked and its keys in the same order.
func (b *bridgeAddresses) maskValue(dec *json.Decoder, out *bytes.Buffer) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	open, ok := tok.(json.Delim)
	if !ok {
		if s, ok := tok.(string); ok {
			tok = b.mask(s)
		}
		return writeToken(out, tok)
	}
	out.WriteString(open.String())
	for first := true; dec.More(); first = false {
		if !first {
			out.WriteByte(',')
		}
		if open == '{' {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			if err := writeToken(out, key); err != nil {
				return err
			}
			out.WriteByte(':')
		}
		if err := b.maskValue(dec, out); err != nil {
			return err
		}
	}
	end, err := dec.Token()
	if err != nil {
		return err
	}
	_, err = fmt.Fprint(out, end)
	return err
}

func writeToken(out *bytes.Buffer, tok json.Token) error {
	lit, err := json.Marshal(tok)
	if err != nil {
		return err
	}
	_, err = out.Write(lit)
	return err
}

func (b *bridgeAddresses) dropRoutes(n *diagNetwork) {
	n.Routes = slices.DeleteFunc(slices.Clone(n.Routes), b.hostRoute)
	n.ActiveRoutes = slices.DeleteFunc(n.ActiveRoutes, func(r ipc.ActiveRoute) bool {
		p, err := netip.ParsePrefix(r.Dest)
		return err == nil && b.hostRoute(p)
	})
}
