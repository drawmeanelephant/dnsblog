package protocol

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

type KV struct {
	Key   string
	Value string
}

const hexDigits = "0123456789ABCDEF"

func EscapeValue(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c <= 0x7E && c != '%' && c != ';' && c != '=' && c != '"' && c != '\\' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&0x0F])
	}
	return b.String()
}

func UnescapeValue(s string) (string, error) {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '%' {
			out = append(out, c)
			continue
		}
		if i+2 >= len(s) {
			return "", fmt.Errorf("truncated percent-escape at index %d", i)
		}
		hi, ok1 := unhex(s[i+1])
		lo, ok2 := unhex(s[i+2])
		if !ok1 || !ok2 {
			return "", fmt.Errorf("invalid percent-escape %q at index %d", s[i:i+3], i)
		}
		out = append(out, (hi<<4)|lo)
		i += 2
	}
	if !utf8.Valid(out) {
		return "", fmt.Errorf("decoded value is not valid UTF-8")
	}
	return string(out), nil
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	default:
		return 0, false
	}
}

func isValidKey(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func FormatKV(pairs []KV) string {
	var b strings.Builder
	first := true
	for _, kv := range pairs {
		if kv.Value == "" {
			continue
		}
		if !first {
			b.WriteByte(';')
		}
		first = false
		b.WriteString(kv.Key)
		b.WriteByte('=')
		b.WriteString(kv.Value)
	}
	return b.String()
}

func ParseKV(raw string) (map[string]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("empty record")
	}
	fields := make(map[string]string)
	parts := strings.Split(raw, ";")
	for _, part := range parts {
		if part == "" {
			return nil, fmt.Errorf("empty field in record")
		}
		eq := strings.IndexByte(part, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("malformed field %q: missing key=value", part)
		}
		k := part[:eq]
		v := part[eq+1:]
		if !isValidKey(k) {
			return nil, fmt.Errorf("invalid key %q", k)
		}
		if _, exists := fields[k]; exists {
			return nil, fmt.Errorf("duplicate key %q", k)
		}
		fields[k] = v
	}
	return fields, nil
}

func SplitTXTStrings(s string, maxStringBytes int) []string {
	if maxStringBytes <= 0 || maxStringBytes > MaxTXTStringLen {
		maxStringBytes = MaxTXTStringLen
	}
	if len(s) == 0 {
		return []string{""}
	}
	var out []string
	for len(s) > maxStringBytes {
		out = append(out, s[:maxStringBytes])
		s = s[maxStringBytes:]
	}
	if len(s) > 0 {
		out = append(out, s)
	}
	return out
}

func JoinTXTStrings(parts []string) string {
	return strings.Join(parts, "")
}
