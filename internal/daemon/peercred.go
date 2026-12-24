package daemon

// Cred identifies the process on the other end of the socket.
type Cred struct {
	UID uint32 // Unix only
	// SID, Admin and Groups are Windows only. Admin means elevated, not just a member of Administrators.
	SID    string
	Admin  bool
	Groups []string
}

// RootOrGroup allows root (on Windows, SYSTEM and elevated administrators) and members of group.
func RootOrGroup(group string, isMember func(c Cred, group string) bool) func(Cred) bool {
	return func(c Cred) bool { return c.privileged() || isMember(c, group) }
}
