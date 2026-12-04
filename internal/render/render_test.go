package render

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestSanitizeTerminalStripsMaliciousEscapes(t *testing.T) {
	malicious := "Hello \x1b[31;1mRED\x1b[0m \x1b]52;c;ZXZpbA==\x07 \x1b]0;PWNED TITLE\x1b\\ \u009b2J \u202eevil\u202c \x00\x07World\nLine2"
	got := SanitizeTerminal(malicious)
	if strings.Contains(got, "\x1b") || strings.Contains(got, "PWNED") || strings.Contains(got, "ZXZpbA") || strings.ContainsRune(got, '\u202e') || strings.ContainsRune(got, '\x00') {
		t.Fatalf("SanitizeTerminal leaked escape or control sequences: %q", got)
	}
	if !strings.Contains(got, "Hello") || !strings.Contains(got, "RED") || !strings.Contains(got, "World\nLine2") {
		t.Fatalf("SanitizeTerminal stripped legitimate text: %q", got)
	}

	single := SanitizeSingleLine("Title\nWith\x1b[2JNewline")
	if strings.Contains(single, "\n") || strings.Contains(single, "\x1b") {
		t.Fatalf("SanitizeSingleLine failed: %q", single)
	}
}

func TestMarkdownRenderingAndSanitization(t *testing.T) {
	md := "# Title \x1b[31mSafe\x1b[0m\n\nThis is **bold** and `code` with [a link](dns://example.org).\n\n- item one\n- item two\n\n> quoted text\n\n```go\nfmt.Println(\"hi\")\n```\n"
	rendered := Markdown(md, Options{Width: 72, Color: false})
	if strings.Contains(rendered, "\x1b") {
		t.Fatalf("expected no ANSI codes when Color=false, got %q", rendered)
	}
	for _, want := range []string{"Title Safe", "bold", "`code`", "a link (dns://example.org)", "• item one", "│ quoted text", "fmt.Println"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered markdown missing %q:\n%s", want, rendered)
		}
	}
}

func TestInteractiveReader(t *testing.T) {
	entries := []ReaderEntry{
		{Domain: "example.org", PostID: "p1", Title: "First Post", Timestamp: "2026-12-03"},
	}
	in := strings.NewReader("1\n\nq\n")
	var out bytes.Buffer
	err := RunInteractiveReader(context.Background(), in, &out, "Test Feed", entries, func(_ context.Context, domain, postID string) (RenderedPost, error) {
		return RenderedPost{
			Domain:      domain,
			PostID:      postID,
			Title:       "First Post",
			Timestamp:   "2026-12-03T00:00:00Z",
			ContentType: "text/markdown",
			SHA256:      "abcd1234",
			Signature:   "valid",
			DNSSEC:      "no",
			Body:        "# Hello Interactive Reader\n",
		}, nil
	}, Options{Width: 72, Color: false})
	if err != nil {
		t.Fatalf("RunInteractiveReader: %v", err)
	}
	if !strings.Contains(out.String(), "Hello Interactive Reader") {
		t.Fatalf("expected rendered post in interactive output:\n%s", out.String())
	}
}
