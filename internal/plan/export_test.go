package plan

// Tracked is how many routes c remembers.
func (c *Contest) Tracked() int { return len(c.removals) }
