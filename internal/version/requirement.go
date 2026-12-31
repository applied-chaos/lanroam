package version

import "time"

// Requirement is a newer Client that an Account asks of this Device. Admin omits it when it asks for nothing.
type Requirement struct {
	MinimumVersion string    `json:"minimum_version"`
	Deadline       time.Time `json:"deadline"`
	// Blocked means the deadline has passed and the Bridge no longer accepts the Device.
	Blocked bool `json:"blocked"`
}

// For is r as it applies to build: nil once build is new enough, and for development builds. A saved r outlives the
// update that satisfies it.
func (r *Requirement) For(build string) *Requirement {
	if r == nil || !Valid(build) || Compare(build, r.MinimumVersion) >= 0 {
		return nil
	}
	return r
}
