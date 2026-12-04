package render

import (
	"strings"
	"unicode/utf8"
)

// SanitizeTerminal strips ANSI/VT escape sequences (CSI, OSC, DCS, APC, etc.)
// and unsafe C0/C1 control characters from untrusted text before terminal output.
func SanitizeTerminal(s string) string {
	return sanitize(s, true)
}

// SanitizeSingleLine strips escape sequences and collapses newlines/tabs to spaces
// for untrusted single-line fields such as titles, authors, and domains.
func SanitizeSingleLine(s string) string {
	return strings.TrimSpace(sanitize(s, false))
}

func sanitize(s string, allowNewlines bool) string {
	var b strings.Builder
	b.Grow(len(s))

	i := 0
	for i < len(s) {
		c := s[i]
		if c == 0x1B {
			i = skipEscapeSequence(s, i)
			continue
		}
		if c == 0x0D { // CR
			i++
			continue
		}
		if c == '\n' {
			if allowNewlines {
				b.WriteByte('\n')
			} else {
				b.WriteByte(' ')
			}
			i++
			continue
		}
		if c == '\t' {
			if allowNewlines {
				b.WriteString("    ")
			} else {
				b.WriteByte(' ')
			}
			i++
			continue
		}
		if c < 0x20 || c == 0x7F {
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		// Strip C1 control runes (U+0080..U+009F) including 8-bit CSI U+009B and OSC U+009D
		if r >= 0x80 && r <= 0x9F {
			if r == 0x9B { // 8-bit CSI
				i += size
				for i < len(s) && !(s[i] >= 0x40 && s[i] <= 0x7E) {
					i++
				}
				if i < len(s) {
					i++
				}
				continue
			}
			i += size
			continue
		}
		// Strip BiDi override/isolate control characters that can spoof terminal text
		if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
			i += size
			continue
		}
		b.WriteRune(r)
		i += size
	}
	return b.String()
}

func skipEscapeSequence(s string, start int) int {
	n := len(s)
	i := start + 1
	if i >= n {
		return n
	}
	switch s[i] {
	case '[': // CSI: ESC [ params intermediates final(0x40..0x7E)
		i++
		for i < n && !(s[i] >= 0x40 && s[i] <= 0x7E) {
			i++
		}
		if i < n {
			i++
		}
		return i
	case ']', 'P', '^', '_', 'X': // OSC, DCS, PM, APC, SOS: terminated by BEL (0x07) or ST (ESC \)
		i++
		for i < n {
			if s[i] == 0x07 {
				return i + 1
			}
			if s[i] == 0x1B && i+1 < n && s[i+1] == '\\' {
				return i + 2
			}
			i++
		}
		return n
	case '(', ')', '*', '+': // Character set designation: 3-byte sequence
		if i+2 <= n {
			return i + 2
		}
		return n
	default:
		return i + 1
	}
}
