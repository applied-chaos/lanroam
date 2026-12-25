package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"unicode"

	"github.com/applied-chaos/lanroam/internal/cli"
	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/testsock"
)

// hostile is JSON-escaped: line breaks, C0, DEL, C1, line and paragraph separators, bidirectional controls.
const hostile = `\n\r\t\u0000\u001b\u007f\u0085\u009b\u2028\u2029\u061c\u200e\u200f\u202a\u202e\u2066\u2069`

func unsafeRune(r rune) bool {
	return r != '\n' && (unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || unicode.Is(unicode.Bidi_Control, r))
}

// fakeDaemon answers with § in every server-supplied string replaced by fill.
func fakeDaemon(t *testing.T, fill string, replies map[string]string) string {
	t.Helper()
	sock := testsock.Path(t)
	ln, err := daemon.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := replies[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			body = `{"error":"refused§ by the server"}`
		}
		_, _ = io.WriteString(w, strings.ReplaceAll(body, "§", fill))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

var replies = func() map[string]string {
	n := `{"network":"Ho§me","account":"Pat§ Lee","account_id":"a","mode":"full","local_ipv6":"block",` +
		`"lan_ipv4":"192.0.2.1§","lan_ipv6":"2001:db8::1§","mac_address":"02:00§","connect_phase":"wait§ing",` +
		`"last_error":"no§ lease","active_routes":[{"dest":"192.0.2.0/24§","via":"feth§0"}]}`
	other := `{"network":"Lab","account":"Sam§","account_id":"b","mode":"subnet"}`
	list := "[" + n + "," + other + "]"
	status := `{"version":"1.0.0§","networks":` + list
	return map[string]string{
		"/v1/networks":           list,
		"/v1/status":             status + `,"update_available":true,"recommended_version":"2.0§"}`,
		"/v1/up":                 n,
		"/v1/networks/Home/mode": n,
		"/v1/login":              `{"login_id":"l","user_code":"BC§DF","verification_uri_complete":"https://example.com/§a","expires_in":60}`,
		"/v1/login/l/wait":       n,
		"/v1/login/token":        n,
	}
}()

func TestOutputStripsControlCharactersFromServerText(t *testing.T) {
	commands := [][]string{
		{"networks"}, {"status"}, {"up"}, {"set", "mode", "Home", "subnet", "--local-ipv6", "block"},
		{"set", "local-ipv6", "Home", "block"}, {"login"}, {"login", "--token", "t"}, {"down"},
	}
	run := func(sock string, args []string) string {
		var o, e bytes.Buffer
		cli.Run(context.Background(), args, &o, &e, cli.Env{Socket: sock})
		return o.String() + e.String()
	}
	plain, dirty := fakeDaemon(t, "", replies), fakeDaemon(t, hostile, replies)
	for _, args := range commands {
		if want, got := run(plain, args), run(dirty, args); got != want {
			t.Errorf("%v:\n got %q\nwant %q", args, got, want)
		}
	}
}

func TestJSONOutputEscapesControlCharactersAndKeepsValues(t *testing.T) {
	var raw string
	if err := json.Unmarshal([]byte(`"Ho`+hostile+`me"`), &raw); err != nil {
		t.Fatal(err)
	}
	sock := fakeDaemon(t, hostile, replies)
	for _, cmd := range []string{"networks", "status"} {
		var o, e bytes.Buffer
		if code := cli.Run(context.Background(), []string{cmd, "--json"}, &o, &e, cli.Env{Socket: sock}); code != 0 {
			t.Fatal(e.String())
		}
		if i := strings.IndexFunc(o.String(), unsafeRune); i >= 0 {
			t.Errorf("%s: raw control character at %d: %q", cmd, i, o.String()[i:])
		}
		var v any
		if err := json.Unmarshal(o.Bytes(), &v); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		if m, ok := v.(map[string]any); ok {
			v = m["networks"]
		}
		if got := v.([]any)[0].(map[string]any)["network"]; got != raw {
			t.Errorf("%s: network %q, want %q", cmd, got, raw)
		}
	}
}
