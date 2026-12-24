package windows

// NetworkDriver returns the version of our adapter's driver and whether LANRoam is tested with it, for diagnostics.
func (b *Backend) NetworkDriver() (version string, tested bool, err error) {
	a, err := b.System.Adapter()
	return a.Driver, err == nil && a.Driver == testedDriver, err
}
