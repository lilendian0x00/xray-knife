//go:build !linux && !darwin && !windows

package sysproxy

import (
	"fmt"
	"runtime"
)

// New reports that the OS proxy settings cannot be managed here, so
// everything but system mode still builds and works.
func New() (Manager, error) {
	return nil, fmt.Errorf("system proxy is not supported on %s", runtime.GOOS)
}

// bootMarker is unused without a Manager: no state gets saved here.
func bootMarker() string { return "" }
