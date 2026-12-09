package regfile

import (
	"reflect"
	"testing"

	"github.com/goodtune/dotvault/internal/config"
	"gopkg.in/yaml.v3"
)

// TestBrowserRegRoundTrip covers the browser section through render → parse
// in both encodings. The empty origin list is the case that matters most: it
// is how a policy revokes an admission a base config made, so it must not
// come back as "unset".
func TestBrowserRegRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name string
		b    config.BrowserConfig
	}{
		{"every field set", config.BrowserConfig{
			Enabled: true,
			Path:    "sites",
			ExtensionOrigins: []string{
				"chrome-extension://abcdefghijklmnopabcdefghijklmnop",
				"safari-web-extension://0a1b2c3d-0000-4000-8000-000000000000",
			},
		}},
		{"explicitly empty origins", config.BrowserConfig{ExtensionOrigins: []string{}}},
		{"unset", config.BrowserConfig{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := validBaseConfig()
			src.Web.Enabled = true
			src.Web.Listen = "127.0.0.1:9000"
			src.Browser = tc.b

			text, err := GenerateText(src)
			if err != nil {
				t.Fatalf("GenerateText: %v", err)
			}
			got, err := Parse([]byte(text))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if !reflect.DeepEqual(got.Browser, src.Browser) {
				t.Errorf("Browser mismatch:\ngot:  %#v\nwant: %#v", got.Browser, src.Browser)
			}

			data, err := Generate(src)
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			got, err = Parse(data)
			if err != nil {
				t.Fatalf("Parse (utf16): %v", err)
			}
			if !reflect.DeepEqual(got.Browser, src.Browser) {
				t.Errorf("Browser mismatch (utf16):\ngot:  %#v\nwant: %#v", got.Browser, src.Browser)
			}

			// The YAML leg. An all-zero section is omitted from the export,
			// so only a section that says something is compared.
			if !tc.b.Enabled && tc.b.Path == "" && len(tc.b.ExtensionOrigins) == 0 {
				return
			}
			y, err := MarshalYAML(src)
			if err != nil {
				t.Fatalf("MarshalYAML: %v", err)
			}
			var back config.Config
			if err := yaml.Unmarshal(y, &back); err != nil {
				t.Fatalf("unmarshal exported YAML: %v\n%s", err, y)
			}
			if !reflect.DeepEqual(back.Browser, src.Browser) {
				t.Errorf("Browser mismatch (yaml):\ngot:  %#v\nwant: %#v\n%s", back.Browser, src.Browser, y)
			}
		})
	}
}
