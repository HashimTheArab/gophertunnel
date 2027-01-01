package resource

import (
	"encoding/json"
	"slices"
	"testing"
)

// Format versions written as strings or arrays must not fail the whole manifest.
func TestManifestFormatVersionRepresentations(t *testing.T) {
	for text, want := range map[string]FormatVersion{
		`2`: 2, `2.0`: 2, `1.5`: 1.5, `"2"`: 2, `"2.0"`: 2, `"2.0.0"`: 2, `[2, 0, 0]`: 2, `"3.1.0"`: 3.1,
		`"x"`: 0, `{}`: 0, `null`: 0,
	} {
		var m Manifest
		if err := json.Unmarshal([]byte(`{"format_version": `+text+`, "header": {"version": [1, 0, 0]}}`), &m); err != nil {
			t.Fatalf("format_version %s: %v", text, err)
		}
		if m.FormatVersion != want {
			t.Fatalf("format_version %s = %v, want %v", text, m.FormatVersion, want)
		}
	}
}

// Version strings follow vanilla's grammar, so partial versions name the same version as their full form.
func TestManifestVersionStrings(t *testing.T) {
	for _, tc := range []struct {
		text string
		want Version
	}{
		{"1", Version{1, 0, 0}}, {"1.2", Version{1, 2, 0}}, {"1.2.3", Version{1, 2, 3}}, {" 1.2.3 ", Version{1, 2, 3}},
		{"1.2.3-beta.1", Version{1, 2, 3}}, {"1.2.3+build", Version{1, 2, 3}}, {"01.0.11", Version{1, 0, 11}},
	} {
		text, want := tc.text, tc.want
		if got, ok := parseVersion(text); !ok || got != want {
			t.Fatalf("parseVersion(%q) = %v, %t, want %v", text, got, ok, want)
		}
	}
	for _, text := range []string{"", "x", "1.x", "1.2-beta", "1.2.3.4", "-1.0.0"} {
		if _, ok := parseVersion(text); ok {
			t.Fatalf("parseVersion(%q) accepted", text)
		}
	}
	var m Manifest
	if err := json.Unmarshal([]byte(`{"header": {"version": "1.0"}, "modules": [{"version": "2"}]}`), &m); err != nil {
		t.Fatal(err)
	}
	if m.Header.Version != (Version{1, 0, 0}) || m.Modules[0].Version != (Version{2, 0, 0}) {
		t.Fatalf("partial versions = %v, %v", m.Header.Version, m.Modules[0].Version)
	}
}

// A manifest keeps its readable subpacks in order, and a broken list never fails the pack.
func TestManifestSubpacks(t *testing.T) {
	for text, want := range map[string]Subpacks{
		`[{"folder_name": "low", "name": "Low", "memory_tier": 1}, {"folder_name": "high", "name": "High"}]`: {{"low", "Low"}, {"high", "High"}},
		`[{"folder_name": "low", "name": 5}]`:                 {{FolderName: "low"}},
		`[{"name": "No folder"}, 3, {"folder_name": "high"}]`: {{FolderName: "high"}},
		`{"folder_name": "low"}`:                              nil,
		`"low"`:                                               nil,
		`null`:                                                nil,
	} {
		var m Manifest
		if err := json.Unmarshal([]byte(`{"subpacks": `+text+`, "header": {"version": [1, 0, 0]}}`), &m); err != nil {
			t.Fatalf("subpacks %s: %v", text, err)
		}
		if !slices.Equal(m.Subpacks, want) {
			t.Errorf("subpacks %s = %v, want %v", text, m.Subpacks, want)
		}
	}
}
