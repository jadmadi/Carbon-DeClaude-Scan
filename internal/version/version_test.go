package version

import (
	"strings"
	"testing"
)

func TestFormatBannerContainsMetadataAndCredits(t *testing.T) {
	got := FormatBanner()
	for _, want := range []string{"carbon-declaude-scan v", "@jadmadi", "MITNC-1.0", "Umber Finch"} {
		if !strings.Contains(got, want) {
			t.Errorf("FormatBanner() missing %q in:\n%s", want, got)
		}
	}
}
