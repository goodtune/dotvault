package handlers

import (
	"bytes"
	"fmt"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// TOMLHandler handles TOML files with deep merge.
type TOMLHandler struct{}

func (h *TOMLHandler) Read(path string) (any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]any{}, nil
		}
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if len(data) == 0 {
		return map[string]any{}, nil
	}

	m, err := parseTOML(string(data))
	if err != nil {
		return nil, fmt.Errorf("parse toml %s: %w", path, err)
	}
	return m, nil
}

func (h *TOMLHandler) Parse(content string) (any, error) {
	if content == "" {
		return map[string]any{}, nil
	}
	m, err := parseTOML(content)
	if err != nil {
		return nil, fmt.Errorf("parse toml content: %w", err)
	}
	return m, nil
}

func (h *TOMLHandler) Merge(existing any, incoming any) (any, error) {
	dst, ok := existing.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("existing: expected map[string]any, got %T", existing)
	}
	src, ok := incoming.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("incoming: expected map[string]any, got %T", incoming)
	}

	return deepMergeTOML(dst, src), nil
}

func (h *TOMLHandler) Write(path string, data any, perm os.FileMode) error {
	m, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("expected map[string]any, got %T", data)
	}

	var buf bytes.Buffer
	if err := encodeTOML(&buf, m, ""); err != nil {
		return fmt.Errorf("marshal toml: %w", err)
	}

	return atomicWrite(path, buf.Bytes(), perm)
}

// deepMergeTOML recursively merges src into dst.
func deepMergeTOML(dst, src map[string]any) map[string]any {
	for key, srcVal := range src {
		dstVal, exists := dst[key]
		if !exists {
			dst[key] = srcVal
			continue
		}

		dstMap, dstOk := dstVal.(map[string]any)
		srcMap, srcOk := srcVal.(map[string]any)
		if dstOk && srcOk {
			dst[key] = deepMergeTOML(dstMap, srcMap)
		} else {
			dst[key] = srcVal
		}
	}
	return dst
}

// parseTOML parses a TOML document into map[string]any.
func parseTOML(input string) (map[string]any, error) {
	root := make(map[string]any)
	current := root

	lines := strings.Split(input, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])

		// Skip empty lines and comments
		if line == "" || line[0] == '#' {
			continue
		}

		// Table header [section] or [section.subsection]
		if line[0] == '[' {
			// Strip trailing comments from headers (e.g., [db] # comment)
			line = stripInlineComment(line)

			// Array of tables [[...]]
			if strings.HasPrefix(line, "[[") {
				if len(line) < 4 || !strings.HasSuffix(line, "]]") {
					return nil, fmt.Errorf("line %d: unterminated array of tables", i+1)
				}
				name := strings.TrimSpace(line[2 : len(line)-2])
				parts := splitTOMLKey(name)
				parent := root
				for _, p := range parts[:len(parts)-1] {
					var err error
					parent, err = ensureTable(parent, p)
					if err != nil {
						return nil, fmt.Errorf("line %d: %w", i+1, err)
					}
				}
				last := parts[len(parts)-1]
				existing, exists := parent[last]
				newTable := make(map[string]any)
				if !exists || existing == nil {
					parent[last] = []any{newTable}
				} else if arr, ok := existing.([]any); ok {
					parent[last] = append(arr, newTable)
				} else {
					return nil, fmt.Errorf("line %d: cannot redefine key %q as array of tables", i+1, name)
				}
				current = newTable
				continue
			}

			if !strings.HasSuffix(line, "]") {
				return nil, fmt.Errorf("line %d: unterminated table header", i+1)
			}
			name := strings.TrimSpace(line[1 : len(line)-1])
			parts := splitTOMLKey(name)
			current = root
			for _, p := range parts {
				var err error
				current, err = ensureTable(current, p)
				if err != nil {
					return nil, fmt.Errorf("line %d: %w", i+1, err)
				}
			}
			continue
		}

		// Key = Value — find the first unquoted '=' to handle quoted keys
		// containing '=' (e.g. "a=b" = 1).
		eqIdx := findUnquotedEquals(line)
		if eqIdx < 0 {
			return nil, fmt.Errorf("line %d: expected key = value", i+1)
		}

		key := strings.TrimSpace(line[:eqIdx])
		valStr := strings.TrimSpace(line[eqIdx+1:])

		// Accumulate multi-line strings that span multiple lines.
		if isMultiLineStringStart(valStr) {
			delim := valStr[:3] // `"""` or `'''`
			isBasic := delim == `"""`
			// Check if it closes on the same line
			rest := valStr[3:]
			if findUnescapedDelim(rest, delim, isBasic) >= 0 {
				// Single-line triple-quoted string — handle normally
			} else {
				// Accumulate subsequent lines until closing delimiter
				var buf strings.Builder
				buf.WriteString(valStr)
				found := false
				for i++; i < len(lines); i++ {
					buf.WriteByte('\n')
					buf.WriteString(lines[i])
					if findUnescapedDelim(lines[i], delim, isBasic) >= 0 {
						found = true
						break
					}
				}
				if !found {
					return nil, fmt.Errorf("line %d: unterminated multi-line string", i+1)
				}
				valStr = buf.String()
			}
		}

		// Handle dotted keys
		parts := splitTOMLKey(key)
		target := current
		for _, p := range parts[:len(parts)-1] {
			var err error
			target, err = ensureTable(target, p)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", i+1, err)
			}
		}

		val, err := parseTOMLValue(valStr)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		target[parts[len(parts)-1]] = val
	}

	return root, nil
}

// errTableConflict is returned when a key that already holds a non-table value
// is reused as a table header or dotted key prefix.
var errTableConflict = fmt.Errorf("key already exists as a non-table value")

func ensureTable(m map[string]any, key string) (map[string]any, error) {
	if v, ok := m[key]; ok {
		if tbl, ok := v.(map[string]any); ok {
			return tbl, nil
		}
		return nil, fmt.Errorf("%w: %q", errTableConflict, key)
	}
	tbl := make(map[string]any)
	m[key] = tbl
	return tbl, nil
}

func isMultiLineStringStart(s string) bool {
	return strings.HasPrefix(s, `"""`) || strings.HasPrefix(s, "'''")
}

// findUnescapedDelim finds the first occurrence of delim in s that is not
// preceded by an odd number of backslashes (for basic strings). For literal
// strings (isBasic=false), escapes are not recognised.
func findUnescapedDelim(s, delim string, isBasic bool) int {
	dlen := len(delim)
	for i := 0; i <= len(s)-dlen; i++ {
		if s[i:i+dlen] == delim {
			if !isBasic {
				return i
			}
			// Count preceding backslashes
			backslashes := 0
			for j := i - 1; j >= 0 && s[j] == '\\'; j-- {
				backslashes++
			}
			if backslashes%2 == 0 {
				return i
			}
		}
	}
	return -1
}

func splitTOMLKey(key string) []string {
	// A key is dot-separated segments, each bare (a.b), basic ("a b", with
	// backslash escapes) or literal ('a b', every byte itself).
	//
	// A basic segment is unescaped here, because encodeTOMLKey escapes on the
	// way out and the two have to be inverses. When this kept the escapes, a
	// key such as "d:\\repos" was read as d:\\repos, written as
	// "d:\\\\repos", and doubled again on every rewrite — which is how a
	// Codex config full of Windows paths grew until Codex could not start.
	//
	// Whitespace inside quotes is part of the key. Outside them it is dropped
	// at the edges of a segment only.
	var parts []string
	var current strings.Builder
	var pending strings.Builder // bare whitespace not yet known to be interior
	started := false            // the segment has content, possibly an empty quoted part

	// Bare whitespace is dropped at the edges of a segment and kept inside
	// it, so it is held back until the next character says which it was.
	// Keeping the interior matters for input that is not valid TOML: "a" b
	// must stay the key `a b`, not become `ab` and overwrite a real ab.
	keepPending := func() {
		current.WriteString(pending.String())
		pending.Reset()
	}
	flush := func() {
		parts = append(parts, current.String())
		current.Reset()
		pending.Reset()
		started = false
	}

	for i := 0; i < len(key); i++ {
		ch := key[i]
		switch {
		case ch == '"':
			// Find the closing quote, stepping over escaped characters so
			// that \" does not end the key.
			j := i + 1
			for j < len(key) && key[j] != '"' {
				if key[j] == '\\' && j+1 < len(key) {
					j++
				}
				j++
			}
			keepPending()
			current.WriteString(unescapeTOMLString(key[i+1 : j]))
			started = true
			i = j
		case ch == '\'':
			j := i + 1
			for j < len(key) && key[j] != '\'' {
				j++
			}
			keepPending()
			current.WriteString(key[i+1 : j])
			started = true
			i = j
		case ch == '.':
			flush()
		case ch == ' ' || ch == '\t':
			if started {
				pending.WriteByte(ch)
			}
		default:
			keepPending()
			current.WriteByte(ch)
			started = true
		}
	}
	flush()
	return parts
}

// findUnquotedEquals finds the first '=' that is not inside a quoted string.
func findUnquotedEquals(s string) int {
	inQuote := false
	quoteChar := byte(0)
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQuote {
			if ch == '\\' && quoteChar == '"' {
				i++ // skip escaped char in basic strings
				continue
			}
			if ch == quoteChar {
				inQuote = false
			}
		} else {
			if ch == '"' || ch == '\'' {
				inQuote = true
				quoteChar = ch
			} else if ch == '=' {
				return i
			}
		}
	}
	return -1
}

func parseTOMLValue(s string) (any, error) {
	if strings.TrimSpace(s) == "" {
		return nil, fmt.Errorf("empty TOML value")
	}

	// Parse multi-line strings before stripping comments, since
	// stripInlineComment does not understand triple-quote delimiters.
	if strings.HasPrefix(s, `"""`) {
		end := findUnescapedDelim(s[3:], `"""`, true)
		if end < 0 {
			return nil, fmt.Errorf("unterminated multi-line basic string")
		}
		value := unescapeTOMLString(s[3 : 3+end])
		remainder := strings.TrimSpace(s[3+end+3:])
		if remainder != "" && remainder[0] != '#' {
			return nil, fmt.Errorf("unexpected content after string: %q", remainder)
		}
		return value, nil
	}
	if strings.HasPrefix(s, "'''") {
		end := findUnescapedDelim(s[3:], "'''", false)
		if end < 0 {
			return nil, fmt.Errorf("unterminated multi-line literal string")
		}
		value := s[3 : 3+end]
		remainder := strings.TrimSpace(s[3+end+3:])
		if remainder != "" && remainder[0] != '#' {
			return nil, fmt.Errorf("unexpected content after string: %q", remainder)
		}
		return value, nil
	}

	// Single-line strings — scan for closing quote, handling escapes.
	if s[0] == '"' {
		end := -1
		for i := 1; i < len(s); i++ {
			if s[i] == '"' {
				// Count consecutive backslashes before the quote.
				backslashes := 0
				for j := i - 1; j >= 1 && s[j] == '\\'; j-- {
					backslashes++
				}
				// Escaped only if preceded by an odd number of backslashes.
				if backslashes%2 == 0 {
					end = i
					break
				}
			}
		}
		if end < 0 {
			return nil, fmt.Errorf("unterminated basic string")
		}
		// Validate no trailing garbage after the closing quote.
		remainder := strings.TrimSpace(s[end+1:])
		if remainder != "" && remainder[0] != '#' {
			return nil, fmt.Errorf("unexpected content after string: %q", remainder)
		}
		return unescapeTOMLString(s[1:end]), nil
	}
	if s[0] == '\'' {
		end := strings.Index(s[1:], "'")
		if end < 0 {
			return nil, fmt.Errorf("unterminated literal string")
		}
		// Validate no trailing garbage after the closing quote.
		remainder := strings.TrimSpace(s[1+end+1:])
		if remainder != "" && remainder[0] != '#' {
			return nil, fmt.Errorf("unexpected content after string: %q", remainder)
		}
		return s[1 : 1+end], nil
	}

	// Strip inline comment for non-string values (handles arrays/tables
	// with trailing comments like [1,2] # comment or {a=1} # comment).
	s = stripInlineComment(s)
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("empty value")
	}

	// Boolean
	if s == "true" {
		return true, nil
	}
	if s == "false" {
		return false, nil
	}

	// Inline array
	if s[0] == '[' {
		return parseTOMLArray(s)
	}

	// Inline table
	if s[0] == '{' {
		return parseTOMLInlineTable(s)
	}

	// Number parsing — strip underscores, then let strconv detect base/format.
	cleaned := strings.ReplaceAll(s, "_", "")

	// Integer (try before float)
	if isIntegerStr(s) {
		if n, err := strconv.ParseInt(cleaned, 0, 64); err == nil {
			return n, nil
		}
	}

	// Float
	if isFloatStr(s) {
		if f, err := strconv.ParseFloat(cleaned, 64); err == nil {
			return f, nil
		}
	}

	return nil, fmt.Errorf("invalid TOML value: %q", s)
}

func stripInlineComment(s string) string {
	inStr := false
	strChar := byte(0)
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inStr {
			// Only a basic string has escapes. In a literal one a backslash
			// is just a backslash, so 'd:\' ends at its closing quote.
			if ch == '\\' && strChar == '"' {
				i++ // skip escaped char
				continue
			}
			if ch == strChar {
				inStr = false
			}
		} else {
			if ch == '"' || ch == '\'' {
				inStr = true
				strChar = ch
			} else if ch == '#' {
				return strings.TrimSpace(s[:i])
			}
		}
	}
	return s
}

// decodeTOMLUnicodeEscape reads the n hex digits of a \u or \U escape from
// the start of s. It reports false for anything that is not exactly n hex
// digits naming a Unicode scalar value, which TOML does not allow either.
func decodeTOMLUnicodeEscape(s string, n int) (rune, bool) {
	if len(s) < n {
		return 0, false
	}
	v, err := strconv.ParseUint(s[:n], 16, 32)
	if err != nil || v > unicode.MaxRune || (v >= 0xD800 && v <= 0xDFFF) {
		return 0, false
	}
	return rune(v), true
}

func unescapeTOMLString(s string) string {
	if s == "" {
		return s
	}

	var b strings.Builder
	b.Grow(len(s))

	for i := 0; i < len(s); {
		ch := s[i]
		if ch != '\\' {
			b.WriteByte(ch)
			i++
			continue
		}

		// Backslash at end: keep as-is.
		if i+1 >= len(s) {
			b.WriteByte('\\')
			break
		}

		next := s[i+1]
		switch next {
		case '\\':
			b.WriteByte('\\')
		case '"':
			b.WriteByte('"')
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'e':
			b.WriteByte(0x1b)
		case 'x':
			if r, ok := decodeTOMLUnicodeEscape(s[i+2:], 2); ok {
				b.WriteRune(r)
				i += 4
				continue
			}
			b.WriteByte('\\')
			b.WriteByte(next)
		case 'u', 'U':
			// \uXXXX and \UXXXXXXXX. Decoded rather than preserved: a
			// preserved escape keeps its backslash, the writer escapes that
			// backslash, and the string comes back meaning something else.
			n := 4
			if next == 'U' {
				n = 8
			}
			if r, ok := decodeTOMLUnicodeEscape(s[i+2:], n); ok {
				b.WriteRune(r)
				i += 2 + n
				continue
			}
			b.WriteByte('\\')
			b.WriteByte(next)
		default:
			// Unknown escape: preserve the backslash and following character.
			b.WriteByte('\\')
			b.WriteByte(next)
		}
		i += 2
	}

	return b.String()
}

func isIntegerStr(s string) bool {
	if len(s) == 0 {
		return false
	}
	start := 0
	if s[0] == '+' || s[0] == '-' {
		start = 1
	}
	if start >= len(s) {
		return false
	}
	// Hex, octal, binary
	if start+1 < len(s) && s[start] == '0' {
		prefix := s[start : start+2]
		if prefix == "0x" || prefix == "0o" || prefix == "0b" {
			return true
		}
	}
	for i := start; i < len(s); i++ {
		if s[i] == '_' {
			continue
		}
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isFloatStr(s string) bool {
	if s == "inf" || s == "+inf" || s == "-inf" || s == "nan" || s == "+nan" || s == "-nan" {
		return true
	}
	hasDot := false
	hasE := false
	for _, ch := range s {
		if ch == '.' {
			hasDot = true
		}
		if ch == 'e' || ch == 'E' {
			hasE = true
		}
	}
	return hasDot || hasE
}

func parseTOMLArray(s string) ([]any, error) {
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return nil, fmt.Errorf("invalid array: %s", s)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return []any{}, nil
	}

	var result []any
	for _, elem := range splitTOMLElements(inner) {
		elem = strings.TrimSpace(elem)
		if elem == "" {
			continue
		}
		val, err := parseTOMLValue(elem)
		if err != nil {
			return nil, err
		}
		result = append(result, val)
	}
	return result, nil
}

func parseTOMLInlineTable(s string) (map[string]any, error) {
	if !strings.HasPrefix(s, "{") || !strings.HasSuffix(s, "}") {
		return nil, fmt.Errorf("invalid inline table: %s", s)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return map[string]any{}, nil
	}

	result := make(map[string]any)
	for _, elem := range splitTOMLElements(inner) {
		elem = strings.TrimSpace(elem)
		if elem == "" {
			continue
		}
		eqIdx := findUnquotedEquals(elem)
		if eqIdx < 0 {
			return nil, fmt.Errorf("inline table: expected key = value in %q", elem)
		}
		rawKey := strings.TrimSpace(elem[:eqIdx])
		valStr := strings.TrimSpace(elem[eqIdx+1:])
		val, err := parseTOMLValue(valStr)
		if err != nil {
			return nil, err
		}
		// Unquote the key using the same logic as splitTOMLKey (single part).
		parts := splitTOMLKey(rawKey)
		// Store into nested maps for dotted keys.
		target := result
		for _, p := range parts[:len(parts)-1] {
			target, err = ensureTable(target, p)
			if err != nil {
				return nil, err
			}
		}
		target[parts[len(parts)-1]] = val
	}
	return result, nil
}

// splitTOMLElements splits comma-separated elements respecting nesting.
func splitTOMLElements(s string) []string {
	var result []string
	depth := 0
	inStr := false
	strChar := byte(0)
	start := 0

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inStr {
			// As in stripInlineComment: only a basic string has escapes.
			if ch == '\\' && strChar == '"' {
				i++
				continue
			}
			if ch == strChar {
				inStr = false
			}
		} else {
			switch ch {
			case '"', '\'':
				inStr = true
				strChar = ch
			case '[', '{':
				depth++
			case ']', '}':
				depth--
			case ',':
				if depth == 0 {
					result = append(result, s[start:i])
					start = i + 1
				}
			}
		}
	}
	if start < len(s) {
		result = append(result, s[start:])
	}
	return result
}

// encodeTOML serialises a map to TOML format.
func encodeTOML(buf *bytes.Buffer, m map[string]any, prefix string) error {
	// Sort keys for deterministic output
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	// Write scalar values first, then tables
	for _, k := range keys {
		v := m[k]
		switch val := v.(type) {
		case map[string]any:
			// Skip — handled after scalars
		case []any:
			// Check if it's an array of tables
			if isArrayOfTables(val) {
				continue
			}
			encodeTOMLKey(buf, k)
			buf.WriteString(" = ")
			encodeTOMLArrayValue(buf, val)
			buf.WriteByte('\n')
		default:
			encodeTOMLKey(buf, k)
			buf.WriteString(" = ")
			encodeTOMLScalar(buf, v)
			buf.WriteByte('\n')
		}
	}

	// Now write sub-tables
	for _, k := range keys {
		v := m[k]
		switch val := v.(type) {
		case map[string]any:
			fullKey := encodeTOMLHeaderKey(prefix, k)
			if buf.Len() > 0 {
				buf.WriteByte('\n')
			}
			buf.WriteString("[")
			buf.WriteString(fullKey)
			buf.WriteString("]\n")
			if err := encodeTOML(buf, val, fullKey); err != nil {
				return err
			}
		case []any:
			if isArrayOfTables(val) {
				fullKey := encodeTOMLHeaderKey(prefix, k)
				for _, elem := range val {
					tbl := elem.(map[string]any)
					if buf.Len() > 0 {
						buf.WriteByte('\n')
					}
					buf.WriteString("[[")
					buf.WriteString(fullKey)
					buf.WriteString("]]\n")
					if err := encodeTOML(buf, tbl, fullKey); err != nil {
						return err
					}
				}
			}
		}
	}

	return nil
}

func isArrayOfTables(arr []any) bool {
	if len(arr) == 0 {
		return false
	}
	for _, elem := range arr {
		if _, ok := elem.(map[string]any); !ok {
			return false
		}
	}
	return true
}

func encodeTOMLKey(buf *bytes.Buffer, key string) {
	// Use bare key if it only contains safe characters
	safe := true
	for _, ch := range key {
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_') {
			safe = false
			break
		}
	}
	if safe && len(key) > 0 {
		buf.WriteString(key)
	} else {
		buf.WriteByte('"')
		buf.WriteString(escapeTOMLBasicString(key))
		buf.WriteByte('"')
	}
}

// escapeTOMLBasicString escapes s for the inside of a double-quoted TOML
// string. It is the inverse of unescapeTOMLString, and keys and values both
// go through this one definition so neither can drift from the reader.
func escapeTOMLBasicString(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	// Byte by byte, not rune by rune: everything that needs escaping is
	// ASCII, and bytes that are not valid UTF-8 pass through as they are
	// instead of being replaced.
	for i := 0; i < len(s); i++ {
		switch ch := s[i]; ch {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\t':
			b.WriteString(`\t`)
		case '\r':
			b.WriteString(`\r`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			// TOML forbids every other control character raw in a basic
			// string. Written raw, a stray one in a key could also end the
			// line the key is on.
			if ch < 0x20 || ch == 0x7f {
				fmt.Fprintf(&b, `\u%04X`, ch)
			} else {
				b.WriteByte(ch)
			}
		}
	}
	return b.String()
}

// encodeTOMLHeaderKey builds a dotted key path for table/array-of-tables headers,
// quoting each segment that contains unsafe characters.
func encodeTOMLHeaderKey(prefix, key string) string {
	var buf bytes.Buffer
	encodeTOMLKey(&buf, key)
	segment := buf.String()
	if prefix != "" {
		return prefix + "." + segment
	}
	return segment
}

func encodeTOMLScalar(buf *bytes.Buffer, v any) {
	switch val := v.(type) {
	case string:
		buf.WriteByte('"')
		buf.WriteString(escapeTOMLBasicString(val))
		buf.WriteByte('"')
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case int64:
		fmt.Fprintf(buf, "%d", val)
	case int:
		fmt.Fprintf(buf, "%d", val)
	case float64:
		switch {
		case math.IsInf(val, 1):
			buf.WriteString("inf")
		case math.IsInf(val, -1):
			buf.WriteString("-inf")
		case math.IsNaN(val):
			buf.WriteString("nan")
		default:
			s := strconv.FormatFloat(val, 'g', -1, 64)
			// Ensure the output contains a decimal point or exponent so it
			// round-trips as a float, not an integer.
			if !strings.ContainsAny(s, ".eE") {
				s += ".0"
			}
			buf.WriteString(s)
		}
	default:
		if v == nil {
			buf.WriteString(`""`)
			return
		}
		// Encode unsupported types as TOML strings to avoid invalid output.
		s := fmt.Sprint(v)
		encodeTOMLScalar(buf, s)
	}
}

func encodeTOMLArrayValue(buf *bytes.Buffer, arr []any) {
	buf.WriteByte('[')
	for i, elem := range arr {
		if i > 0 {
			buf.WriteString(", ")
		}
		encodeTOMLInlineValue(buf, elem)
	}
	buf.WriteByte(']')
}

// encodeTOMLInlineValue writes any value in inline TOML syntax, handling
// nested maps (inline tables) and arrays recursively.
func encodeTOMLInlineValue(buf *bytes.Buffer, v any) {
	switch val := v.(type) {
	case map[string]any:
		buf.WriteByte('{')
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for j, k := range keys {
			if j > 0 {
				buf.WriteString(", ")
			}
			encodeTOMLKey(buf, k)
			buf.WriteString(" = ")
			encodeTOMLInlineValue(buf, val[k])
		}
		buf.WriteByte('}')
	case []any:
		encodeTOMLArrayValue(buf, val)
	default:
		encodeTOMLScalar(buf, v)
	}
}
