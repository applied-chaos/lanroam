package daemon_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestDiagKeepsItsKeysWhenTheBridgeIsNamedLikeOne(t *testing.T) {
	t.Parallel()
	for _, host := range []string{"network", "version", "endpoint", "mtu"} {
		e := newEnv(t, nil)
		e.admin.Endpoint = host + ":51820"
		e.login()
		b, err := e.client.Diag(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		var got struct {
			Version  *string
			Networks []struct {
				Network, Endpoint *string
				MTU               *json.Number
			}
		}
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if got.Version == nil || len(got.Networks) != 1 || got.Networks[0].Network == nil || got.Networks[0].Endpoint == nil || got.Networks[0].MTU == nil {
			t.Errorf("%s: a key is missing: %s", host, b)
		}
		if strings.Contains(string(b), host+":51820") {
			t.Errorf("%s: bundle leaks the Bridge: %s", host, b)
		}
	}
}
