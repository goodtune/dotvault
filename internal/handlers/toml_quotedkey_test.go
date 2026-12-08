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
		// Not valid TOML, but nothing is thrown away: two different malformed
		// keys must not become the same key.
		{`a"b"c`, []string{"abc"}},
		{`"a""b"`, []string{"ab"}},
		{`"a"x.c`, []string{"ax", "c"}},
		// Whitespace between a quoted part and bare text is interior, and
		// stays: these are not the key `ab`.
		{`"a" b`, []string{"a b"}},
		{`a "b"`, []string{"a b"}},
		{`a b`, []string{"a b"}},
		{`"a" . "b" `, []string{"a", "b"}},
		{"\t x \t", []string{"x"}},
		{`"unterminated`, []string{"unterminated"}},
		{`"trailing\`, []string{`trailing\`}},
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

// Reading and writing a basic string are inverses for every escape TOML
// defines, in keys and in values alike. An escape the reader merely preserved
// would keep its backslash, have that backslash escaped on the way out, and
// come back as a different string.
func TestTOMLBasicStringEscapesRoundTrip(t *testing.T) {
	for _, tc := range []struct{ escaped, want string }{
		{`caf\u00e9`, "café"},
		{`\U0001F511`, "\U0001F511"},
		{`bell\bform\f`, "bell\bform\f"},
		{`tab\tnl\ncr\r`, "tab\tnl\ncr\r"},
		{`q\"b\\`, `q"b\`},
		{`esc\e hex\x41`, "esc\x1b hexA"},
		// Not escapes TOML defines: left exactly as written.
		{`\u12`, `\u12`},
		{`\uD800`, `\uD800`},
		{`\q`, `\q`},
	} {
		if got := unescapeTOMLString(tc.escaped); got != tc.want {
			t.Errorf("unescapeTOMLString(%s) = %q, want %q", tc.escaped, got, tc.want)
		}
	}
	for _, s := range []string{"bad\xffutf8", "café", "a\x00b", "a\x1bb\x7f", "line\nbreak", `back\slash "quoted"`, "\b\f\t\r", "🔑"} {
		esc := escapeTOMLBasicString(s)
		if strings.ContainsAny(esc, "\n\r\x00\x1b\x7f") {
			t.Errorf("escapeTOMLBasicString(%q) = %q still holds a raw control character", s, esc)
		}
		if got := unescapeTOMLString(esc); got != s {
			t.Errorf("%q did not survive escape then unescape: %q via %s", s, got, esc)
		}
	}
}

// Array-of-tables headers go through the same key reader.
func TestTOMLQuotedKeyInArrayOfTablesHeader(t *testing.T) {
	const doc = "[[mounts.\"d:\\\\data\"]]\nname = \"a\"\n\n[[mounts.\"d:\\\\data\"]]\nname = \"b\"\n"
	h := &TOMLHandler{}
	data, err := h.Parse(doc)
	if err != nil {
		t.Fatal(err)
	}
	arr, _ := data.(map[string]any)["mounts"].(map[string]any)[`d:\data`].([]any)
	if len(arr) != 2 {
		t.Fatalf("want two tables under mounts.%q, got %v", `d:\data`, data)
	}
	path := filepath.Join(t.TempDir(), "c.toml")
	if err := h.Write(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	again, err := h.Read(path)
	if err != nil || !reflect.DeepEqual(again, data) {
		out, _ := os.ReadFile(path)
		t.Errorf("round trip changed the document (%v):\n%s", err, out)
	}
}

// A literal (single-quoted) string has no escapes, so a Windows path ending
// in a backslash closes at its quote. The comment stripper and the
// inline-table splitter used to read that backslash as escaping the quote and
// reject the line.
func TestTOMLLiteralStringEndingInBackslash(t *testing.T) {
	const doc = `['d:\'] # a trusted folder
x = 1

[t]
paths = { 'a\' = 1, b = 2 }
`
	h := &TOMLHandler{}
	data, err := h.Parse(doc)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	m := data.(map[string]any)
	if _, ok := m[`d:\`].(map[string]any); !ok {
		t.Errorf("no table keyed %q: %v", `d:\`, m)
	}
	paths, _ := m["t"].(map[string]any)["paths"].(map[string]any)
	if len(paths) != 2 {
		t.Errorf("inline table = %v, want two keys", paths)
	}
}

// A malformed key must not be folded into a well-formed one. If `"a" b` were
// read as ab, the line after it would overwrite its value and the next
// rewrite would drop a setting the user wrote.
func TestTOMLMalformedKeyDoesNotCollideWithARealOne(t *testing.T) {
	h := &TOMLHandler{}
	data, err := h.Parse("\"a\" b = 1\nab = 2\n")
	if err != nil {
		t.Fatal(err)
	}
	m := data.(map[string]any)
	if len(m) != 2 {
		t.Errorf("two different keys became %v", m)
	}
}
