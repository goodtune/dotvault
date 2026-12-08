package handlers

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Codex keeps its trusted folders as double-quoted table keys, and on Windows
// those keys are paths full of backslashes. A key must come back out of a
// read-then-write exactly as it went in: when the reader kept the escapes and
// the writer escaped them again, every sync doubled the backslashes, the key
// stopped naming the folder, Codex added a fresh one, and the file grew until
// Codex could no longer start.
func TestTOMLQuotedKeysSurviveRepeatedRewrites(t *testing.T) {
	const doc = `model = "gpt"

[projects."d:\\repos\\foobar"]
trust_level = "trusted"

[projects."C:\\Users\\me\\say \"hi\""]
trust_level = "trusted"
`
	h := &TOMLHandler{}
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}

	var first string
	for pass := 1; pass <= 5; pass++ {
		existing, err := h.Read(path)
		if err != nil {
			t.Fatalf("pass %d: Read: %v", pass, err)
		}
		incoming, err := h.Parse("model = \"gpt\"\n")
		if err != nil {
			t.Fatal(err)
		}
		merged, err := h.Merge(existing, incoming)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.Write(path, merged, 0o600); err != nil {
			t.Fatalf("pass %d: Write: %v", pass, err)
		}
		out, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if pass == 1 {
			first = string(out)
			for _, want := range []string{`[projects."d:\\repos\\foobar"]`, `[projects."C:\\Users\\me\\say \"hi\""]`} {
				if !strings.Contains(first, want) {
					t.Fatalf("after one rewrite the file has no %s:\n%s", want, first)
				}
			}
			continue
		}
		if string(out) != first {
			t.Fatalf("pass %d changed a file nothing asked it to change:\n%s", pass, out)
		}
	}

	// And the parsed key is the folder itself, one backslash per separator.
	data, err := h.Read(path)
	if err != nil {
		t.Fatal(err)
	}
	projects, _ := data.(map[string]any)["projects"].(map[string]any)
	for _, key := range []string{`d:\repos\foobar`, `C:\Users\me\say "hi"`} {
		if _, ok := projects[key]; !ok {
			t.Errorf("no project keyed %q; keys are %v", key, reflect.ValueOf(projects).MapKeys())
		}
	}
}

func TestSplitTOMLKey(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want []string
	}{
		{`a.b.c`, []string{"a", "b", "c"}},
		{` a . b `, []string{"a", "b"}},
		{`projects."d:\\repos\\foobar"`, []string{"projects", `d:\repos\foobar`}},
		// A literal (single-quoted) key has no escapes: every byte is itself.
		{`projects.'d:\repos\foobar'`, []string{"projects", `d:\repos\foobar`}},
		{`projects.'d:\\share'`, []string{"projects", `d:\\share`}},
		// An escaped quote does not end the key, and a dot after it is still
		// inside the quotes.
		{`"a\"b.c".d`, []string{`a"b.c`, "d"}},
		{`"tab\there"`, []string{"tab\there"}},
		{`"dotted.inside"`, []string{"dotted.inside"}},
		// Whitespace inside quotes is part of the key; around them it is not.
		{` " padded " . x`, []string{" padded ", "x"}},
		{`""`, []string{""}},
	} {
		if got := splitTOMLKey(tc.in); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("splitTOMLKey(%s) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// The same keys in the other two places a key is written: an ordinary
// key = value line, and an inline table.
func TestTOMLQuotedKeysInAssignmentsAndInlineTables(t *testing.T) {
	const doc = `"c:\\tools" = "x"
paths = { "d:\\data" = 1 }
`
	h := &TOMLHandler{}
	data, err := h.Parse(doc)
	if err != nil {
		t.Fatal(err)
	}
	m := data.(map[string]any)
	if m[`c:\tools`] != "x" {
		t.Errorf(`top-level key not unescaped: %v`, m)
	}
	if _, ok := m["paths"].(map[string]any)[`d:\data`]; !ok {
		t.Errorf("inline-table key not unescaped: %v", m["paths"])
	}

	path := filepath.Join(t.TempDir(), "c.toml")
	if err := h.Write(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	again, err := h.Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(again, data) {
		out, _ := os.ReadFile(path)
		t.Errorf("a write and a read changed the document:\n%s\ngot  %v\nwant %v", out, again, data)
	}
}
