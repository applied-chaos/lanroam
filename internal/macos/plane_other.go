//go:build !(darwin && cgo)

package macos

import "errors"

// NewPlane is unavailable without macOS and cgo.
func NewPlane(PlaneConfig) (Plane, error) {
	return nil, errors.New("the macOS data plane needs a darwin build with cgo")
}
