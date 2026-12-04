package protocol

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

type PostDocument struct {
	Title       string
	Date        time.Time
	Author      string
	Summary     string
	Tags        []string
	ID          string
	ContentType string
	Replaces    string
	Body        string
}

func ParsePostFile(raw []byte, filename string) (PostDocument, error) {
	if !utf8.Valid(raw) {
		return PostDocument{}, fmt.Errorf("post file is not valid UTF-8")
	}
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	doc := PostDocument{
		ContentType: ContentTypeMarkdown,
	}
	if strings.EqualFold(filepath.Ext(filename), ".txt") {
		doc.ContentType = ContentTypePlain
	}

	body := text
	if strings.HasPrefix(text, "---\n") {
		rest := text[4:]
		idx := strings.Index(rest, "\n---\n")
		endDelimLen := 5
		if idx < 0 && strings.HasSuffix(rest, "\n---") {
			idx = len(rest) - 4
			endDelimLen = 4
		}
		if idx >= 0 {
			fm := rest[:idx]
			body = strings.TrimPrefix(rest[idx+endDelimLen:], "\n")
			if err := parseFrontmatter(fm, &doc); err != nil {
				return PostDocument{}, err
			}
		}
	}

	doc.Body = strings.TrimRight(body, "\n") + "\n"
	if strings.TrimSpace(body) == "" {
		doc.Body = ""
	}

	if doc.Title == "" {
		doc.Title = extractMarkdownHeading(doc.Body)
	}
	if doc.Title == "" && filename != "" {
		base := filepath.Base(filename)
		ext := filepath.Ext(base)
		doc.Title = strings.TrimSuffix(base, ext)
	}
	if doc.Title == "" {
		return PostDocument{}, fmt.Errorf("post title is required (add frontmatter 'title:' or a '# Heading')")
	}
	if doc.Date.IsZero() {
		doc.Date = time.Now().UTC().Truncate(time.Second)
	}
	if doc.ID != "" {
		if err := ValidatePostID(doc.ID); err != nil {
			return PostDocument{}, fmt.Errorf("frontmatter id: %w", err)
		}
	}
	if doc.Replaces != "" {
		if err := ValidatePostID(doc.Replaces); err != nil {
			return PostDocument{}, fmt.Errorf("frontmatter replaces: %w", err)
		}
	}
	return doc, nil
}

func parseFrontmatter(fm string, doc *PostDocument) error {
	for _, line := range strings.Split(fm, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		colon := strings.IndexByte(trimmed, ':')
		if colon <= 0 {
			return fmt.Errorf("invalid frontmatter line %q", trimmed)
		}
		key := strings.ToLower(strings.TrimSpace(trimmed[:colon]))
		val := strings.TrimSpace(trimmed[colon+1:])
		val = trimQuotes(val)

		switch key {
		case "title":
			doc.Title = val
		case "author":
			doc.Author = val
		case "summary", "description":
			doc.Summary = val
		case "id":
			doc.ID = strings.ToLower(val)
		case "replaces":
			doc.Replaces = strings.ToLower(val)
		case "content_type", "ct":
			if val != ContentTypeMarkdown && val != ContentTypePlain {
				return fmt.Errorf("unsupported content_type %q", val)
			}
			doc.ContentType = val
		case "date":
			parsed, err := parseFlexibleDate(val)
			if err != nil {
				return fmt.Errorf("invalid frontmatter date %q: %w", val, err)
			}
			doc.Date = parsed
		case "tags":
			val = strings.TrimPrefix(val, "[")
			val = strings.TrimSuffix(val, "]")
			for _, t := range strings.Split(val, ",") {
				t = strings.TrimSpace(trimQuotes(strings.TrimSpace(t)))
				if t != "" {
					doc.Tags = append(doc.Tags, t)
				}
			}
		}
	}
	return nil
}

func trimQuotes(s string) string {
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func parseFlexibleDate(val string) (time.Time, error) {
	layouts := []string{
		time.RFC3339,
		"2006-01-02 15:04:05",
		"2006-01-02 15:04",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, val); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("expected RFC3339 or YYYY-MM-DD")
}

func extractMarkdownHeading(body string) string {
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "# ") {
			return strings.TrimSpace(strings.TrimPrefix(trimmed, "# "))
		}
	}
	return ""
}

func GeneratePostID(title string, date time.Time, sha256Hex string) string {
	datePrefix := date.UTC().Format("2006-01-02")
	shortHash := sha256Hex
	if len(shortHash) > 8 {
		shortHash = shortHash[:8]
	}
	slug := slugify(title, 63-len(datePrefix)-len(shortHash)-2)
	if slug == "" {
		return fmt.Sprintf("%s-%s", datePrefix, shortHash)
	}
	return fmt.Sprintf("%s-%s-%s", datePrefix, slug, shortHash)
}

func slugify(s string, maxLen int) string {
	if maxLen <= 0 {
		return ""
	}
	var b strings.Builder
	prevDash := true
	for _, r := range strings.ToLower(s) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevDash = false
		default:
			if !prevDash && b.Len() > 0 {
				b.WriteByte('-')
				prevDash = true
			}
		}
		if b.Len() >= maxLen {
			break
		}
	}
	return strings.Trim(b.String(), "-")
}
