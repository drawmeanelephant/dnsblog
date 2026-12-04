package render

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
)

type ReaderEntry struct {
	Domain    string
	BlogTitle string
	PostID    string
	Title     string
	Timestamp string
}

type RenderedPost struct {
	Domain      string
	PostID      string
	Title       string
	Author      string
	Timestamp   string
	ContentType string
	SHA256      string
	Signature   string
	DNSSEC      string
	Body        string
}

type PostFetcher func(ctx context.Context, domain, postID string) (RenderedPost, error)

func RunInteractiveReader(ctx context.Context, in io.Reader, out io.Writer, heading string, entries []ReaderEntry, fetch PostFetcher, opts Options) error {
	if len(entries) == 0 {
		fmt.Fprintln(out, "No posts available to read.")
		return nil
	}
	scanner := bufio.NewScanner(in)
	const pageSize = 10
	page := 0
	totalPages := (len(entries) + pageSize - 1) / pageSize

	for {
		start := page * pageSize
		end := start + pageSize
		if end > len(entries) {
			end = len(entries)
		}

		fmt.Fprintf(out, "\n=== %s (page %d/%d) ===\n", SanitizeSingleLine(heading), page+1, totalPages)
		for i := start; i < end; i++ {
			e := entries[i]
			fmt.Fprintf(out, "  [%d] %s  %s (%s)\n", i+1, SanitizeSingleLine(e.Timestamp), SanitizeSingleLine(e.Title), SanitizeSingleLine(e.Domain))
		}
		fmt.Fprint(out, "\nEnter post number, [n]ext, [p]rev, or [q]uit: ")
		if !scanner.Scan() {
			return nil
		}
		cmd := strings.ToLower(strings.TrimSpace(scanner.Text()))
		switch cmd {
		case "q", "quit", "exit":
			return nil
		case "n", "next":
			if page+1 < totalPages {
				page++
			}
		case "p", "prev":
			if page > 0 {
				page--
			}
		default:
			idx, err := strconv.Atoi(cmd)
			if err != nil || idx < 1 || idx > len(entries) {
				fmt.Fprintln(out, "Invalid selection.")
				continue
			}
			chosen := entries[idx-1]
			post, err := fetch(ctx, chosen.Domain, chosen.PostID)
			if err != nil {
				fmt.Fprintf(out, "Error reading post: %v\n", err)
				continue
			}
			fmt.Fprintf(out, "\n────────────────────────────────────────────────────────────\n")
			fmt.Fprintf(out, "Title:     %s\n", SanitizeSingleLine(post.Title))
			fmt.Fprintf(out, "Domain:    %s | Post: %s\n", SanitizeSingleLine(post.Domain), SanitizeSingleLine(post.PostID))
			if post.Author != "" {
				fmt.Fprintf(out, "Author:    %s | Published: %s\n", SanitizeSingleLine(post.Author), SanitizeSingleLine(post.Timestamp))
			} else {
				fmt.Fprintf(out, "Published: %s\n", SanitizeSingleLine(post.Timestamp))
			}
			fmt.Fprintf(out, "Integrity: SHA-256 verified (%s)\n", SanitizeSingleLine(post.SHA256))
			fmt.Fprintf(out, "Signature: %s | DNSSEC AD: %s\n", SanitizeSingleLine(post.Signature), SanitizeSingleLine(post.DNSSEC))
			fmt.Fprintf(out, "────────────────────────────────────────────────────────────\n\n")
			if post.ContentType == "text/plain" {
				fmt.Fprintln(out, SanitizeTerminal(post.Body))
			} else {
				fmt.Fprintln(out, Markdown(post.Body, opts))
			}
			fmt.Fprint(out, "Press Enter to return to list (or 'q' to quit): ")
			if !scanner.Scan() {
				return nil
			}
			if strings.EqualFold(strings.TrimSpace(scanner.Text()), "q") {
				return nil
			}
		}
	}
}
