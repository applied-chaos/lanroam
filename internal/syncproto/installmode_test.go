package syncproto

import (
	"encoding/json"
	"testing"
)

func TestInstallModeParsesAtTheBoundary(t *testing.T) {
	for in, want := range map[string]InstallMode{`"native"`: InstallModeNative, `"docker"`: InstallModeDocker, `"openwrt"`: InstallModeOpenWRT, `"opnsense"`: InstallModeOPNsense, `"snap"`: InstallModeUnknown, `""`: InstallModeUnknown} {
		var h Hello
		if err := json.Unmarshal([]byte(`{"install_mode":`+in+`}`), &h); err != nil || h.InstallMode != want {
			t.Errorf("%s: got %q, %v; want %q", in, h.InstallMode, err, want)
		}
	}
}
