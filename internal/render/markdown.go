package render

import (
	"fmt"
	"strings"
)

const (
	ansiReset   = "\x1b[0m"
	ansiBold    = "\x1b[1m"
	ansiDim     = "\x1b[2m"
	ansiItalic  = "\x1b[3m"
	ansiCyan    = "\x1b[36m"
	ansiYellow  = "\x1b[33m"
	ansiGreen   = "\x1b[32m"
	ansiMagenta = "\x1b[35m"
)

type Options struct {
	Width int
	Color bool
}

func Markdown(raw string, opts Options) string {
	width := opts.Width
	if width <= 20 {
		width = 80
	}
	clean := SanitizeTerminal(raw)
	lines := strings.Split(clean, "\n")

	var out strings.Builder
	inCode := false
	codeLang := ""

	style := func(code, text string) string {
		if !opts.Color {
			return text
		}
		return code + text + ansiReset
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)

		if strings.HasPrefix(trimmed, "```") {
			if !inCode {
				inCode = true
				codeLang = strings.TrimSpace(strings.TrimPrefix(trimmed, "```"))
				header := "─── code"
				if codeLang != "" {
					header = "─── " + codeLang
				}
				out.WriteString(style(ansiDim, header+" "+strings.Repeat("─", maxInt(4, width-len(header)-2))) + "\n")
			} else {
				inCode = false
				codeLang = ""
				out.WriteString(style(ansiDim, strings.Repeat("─", minInt(width-2, 48))) + "\n")
			}
			continue
		}

		if inCode {
			out.WriteString("  " + style(ansiYellow, line) + "\n")
			continue
		}

		if trimmed == "" {
			out.WriteByte('\n')
			continue
		}

		if isHorizontalRule(trimmed) {
			out.WriteString(style(ansiDim, strings.Repeat("─", minInt(width, 60))) + "\n")
			continue
		}

		if strings.HasPrefix(trimmed, "# ") {
			title := strings.TrimSpace(strings.TrimPrefix(trimmed, "# "))
			out.WriteString(style(ansiBold+ansiCyan, title) + "\n")
			out.WriteString(style(ansiCyan, strings.Repeat("═", minInt(len([]rune(title)), width))) + "\n")
			continue
		}
		if strings.HasPrefix(trimmed, "## ") {
			title := strings.TrimSpace(strings.TrimPrefix(trimmed, "## "))
			out.WriteString(style(ansiBold+ansiGreen, title) + "\n")
			out.WriteString(style(ansiDim, strings.Repeat("─", minInt(len([]rune(title)), width))) + "\n")
			continue
		}
		if strings.HasPrefix(trimmed, "### ") {
			title := strings.TrimSpace(strings.TrimPrefix(trimmed, "### "))
			out.WriteString(style(ansiBold+ansiMagenta, title) + "\n")
			continue
		}

		if strings.HasPrefix(trimmed, ">") {
			quote := strings.TrimSpace(strings.TrimPrefix(trimmed, ">"))
			for _, wl := range wrapText(quote, width-4) {
				out.WriteString(style(ansiDim, "│ ") + style(ansiItalic, renderInline(wl, opts.Color)) + "\n")
			}
			continue
		}

		if strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "* ") {
			item := strings.TrimSpace(trimmed[2:])
			wrapped := wrapText(item, width-4)
			for i, wl := range wrapped {
				prefix := "  "
				if i == 0 {
					prefix = "• "
				}
				out.WriteString("  " + style(ansiCyan, prefix) + renderInline(wl, opts.Color) + "\n")
			}
			continue
		}

		for _, wl := range wrapText(trimmed, width) {
			out.WriteString(renderInline(wl, opts.Color) + "\n")
		}
	}

	return out.String()
}

func renderInline(s string, color bool) string {
	var b strings.Builder
	i := 0
	for i < len(s) {
		if s[i] == '`' {
			if end := strings.IndexByte(s[i+1:], '`'); end >= 0 {
				code := s[i+1 : i+1+end]
				if color {
					b.WriteString(ansiYellow + code + ansiReset)
				} else {
					b.WriteString("`" + code + "`")
				}
				i = i + 1 + end + 1
				continue
			}
		}
		if strings.HasPrefix(s[i:], "**") {
			if end := strings.Index(s[i+2:], "**"); end >= 0 {
				inner := s[i+2 : i+2+end]
				if color {
					b.WriteString(ansiBold + inner + ansiReset)
				} else {
					b.WriteString(inner)
				}
				i = i + 2 + end + 2
				continue
			}
		}
		if s[i] == '[' {
			closeBracket := strings.IndexByte(s[i+1:], ']')
			if closeBracket >= 0 && i+1+closeBracket+1 < len(s) && s[i+1+closeBracket+1] == '(' {
				rest := s[i+1+closeBracket+2:]
				if closeParen := strings.IndexByte(rest, ')'); closeParen >= 0 {
					label := s[i+1 : i+1+closeBracket]
					target := rest[:closeParen]
					if color {
						b.WriteString(fmt.Sprintf("%s%s%s (%s%s%s)", ansiBold, label, ansiReset, ansiCyan, target, ansiReset))
					} else {
						b.WriteString(fmt.Sprintf("%s (%s)", label, target))
					}
					i = i + 1 + closeBracket + 2 + closeParen + 1
					continue
				}
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func wrapText(s string, width int) []string {
	if width <= 10 || len(s) <= width {
		return []string{s}
	}
	words := strings.Fields(s)
	if len(words) == 0 {
		return []string{""}
	}
	var lines []string
	cur := words[0]
	for _, w := range words[1:] {
		if len([]rune(cur))+1+len([]rune(w)) > width {
			lines = append(lines, cur)
			cur = w
		} else {
			cur += " " + w
		}
	}
	lines = append(lines, cur)
	return lines
}

func isHorizontalRule(s string) bool {
	if len(s) < 3 {
		return false
	}
	ch := s[0]
	if ch != '-' && ch != '*' && ch != '_' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] != ch && s[i] != ' ' {
			return false
		}
	}
	return true
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
