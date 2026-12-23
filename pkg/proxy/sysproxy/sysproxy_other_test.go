//go:build !linux && !darwin && !windows

package sysproxy

import (
	"runtime"
	"strings"
	"testing"
)

func TestNewReportsUnsupportedPlatform(t *testing.T) {
	mgr, err := New()
	if err == nil || mgr != nil {
		t.Fatalf("New() = %v, %v; want no manager and an error", mgr, err)
	}
	if !strings.Contains(err.Error(), runtime.GOOS) {
		t.Fatalf("error %q does not name %s", err, runtime.GOOS)
	}
}
