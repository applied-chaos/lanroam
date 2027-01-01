package plan

// ManagedSetting names a setting the organisation fixes. Admin may send names this build does not know.
type ManagedSetting string

// ManagedRouteMode covers the extra routes too.
const (
	ManagedRouteMode         ManagedSetting = "route_mode"
	ManagedLocalIPv6         ManagedSetting = "local_ipv6"
	ManagedBlockReconnecting ManagedSetting = "block_reconnecting"
	ManagedLocalLANAccess    ManagedSetting = "local_lan_access"
)
