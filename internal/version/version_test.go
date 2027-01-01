package version

import (
	"strings"
	"testing"
)

func TestFormatBannerContainsMetadataAndCredits(t *testing.T) {
	if Version != "0.1.1" {
		t.Fatalf("Version = %q, want %q", Version, "0.1.1")
	}
	got := FormatBanner()
	cases := []struct {
		name string
		want string
	}{
		{name: "version prefix", want: "carbon-declaude-scan v0.1.1"},
		{name: "contributor handle", want: "@jadmadi"},
		{name: "license identifier", want: "MITNC-1.0"},
		{name: "capability summary", want: "Umber Finch"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(got, tc.want) {
				t.Errorf("FormatBanner() missing %q in:\n%s", tc.want, got)
			}
		})
	}
}
