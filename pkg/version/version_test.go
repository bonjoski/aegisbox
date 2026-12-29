package version_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/aegisbox/pkg/version"
	"github.com/bonjoski/kit/buildinfo"
)

func TestVersion_Format(t *testing.T) {
	if version.Current == "" {
		t.Fatal("expected non-empty version.Current")
	}
	if version.Version != version.Current {
		t.Errorf("expected Version to match Current by default, got %s vs %s", version.Version, version.Current)
	}
	if err := buildinfo.CheckVersionFile(filepath.Join("..", "..", "VERSION"), version.Version); err != nil {
		t.Fatalf("VERSION mismatch: %v", err)
	}

	full := version.Full()
	if !strings.Contains(full, version.Current) {
		t.Errorf("expected full version string to contain %s, got: %s", version.Current, full)
	}
}
