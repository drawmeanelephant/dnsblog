package blog

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/drawmeanelephant/dnsblog/internal/protocol"
)

type Subscription struct {
	Domain       string    `json:"domain"`
	Title        string    `json:"title,omitempty"`
	PinnedKey    string    `json:"pinned_pk,omitempty"`
	AddedAt      time.Time `json:"added_at"`
	LastChecked  time.Time `json:"last_checked,omitempty"`
	LastLatestID string    `json:"last_latest_id,omitempty"`
}

type SubscriptionStore struct {
	Path          string
	Subscriptions []Subscription `json:"subscriptions"`
}

func LoadSubscriptions(configDir string) (*SubscriptionStore, error) {
	path := filepath.Join(configDir, "subscriptions.json")
	store := &SubscriptionStore{Path: path}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return store, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(data, store); err != nil {
		return nil, fmt.Errorf("parse subscriptions: %w", err)
	}
	store.Path = path
	return store, nil
}

func (s *SubscriptionStore) Save() error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	sort.Slice(s.Subscriptions, func(i, j int) bool {
		return s.Subscriptions[i].Domain < s.Subscriptions[j].Domain
	})
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.Path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.Path)
}

func (s *SubscriptionStore) Follow(domain string, meta *protocol.BlogMeta) (Subscription, bool, error) {
	norm, err := protocol.NormalizeDomain(domain)
	if err != nil {
		return Subscription{}, false, err
	}
	for i := range s.Subscriptions {
		if s.Subscriptions[i].Domain == norm {
			if meta != nil {
				if meta.Title != "" {
					s.Subscriptions[i].Title = meta.Title
				}
				if s.Subscriptions[i].PinnedKey == "" && meta.PublicKey != "" {
					s.Subscriptions[i].PinnedKey = meta.PublicKey
				}
			}
			return s.Subscriptions[i], false, nil
		}
	}
	sub := Subscription{
		Domain:  norm,
		AddedAt: time.Now().UTC().Truncate(time.Second),
	}
	if meta != nil {
		sub.Title = meta.Title
		sub.PinnedKey = meta.PublicKey
	}
	s.Subscriptions = append(s.Subscriptions, sub)
	return sub, true, nil
}

func (s *SubscriptionStore) Unfollow(domain string) (bool, error) {
	norm, err := protocol.NormalizeDomain(domain)
	if err != nil {
		return false, err
	}
	for i := range s.Subscriptions {
		if s.Subscriptions[i].Domain == norm {
			s.Subscriptions = append(s.Subscriptions[:i], s.Subscriptions[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

type FeedItem struct {
	Domain    string    `json:"domain"`
	BlogTitle string    `json:"blog_title"`
	PostID    string    `json:"post_id"`
	Title     string    `json:"title"`
	Author    string    `json:"author,omitempty"`
	Summary   string    `json:"summary,omitempty"`
	Body      string    `json:"body,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

type FeedResult struct {
	Items    []FeedItem `json:"items"`
	Warnings []string   `json:"warnings,omitempty"`
	Errors   []string   `json:"errors,omitempty"`
}

func (r *Reader) FetchFeed(ctx context.Context, subs []Subscription, limitPerBlog int, includeBody bool) FeedResult {
	if limitPerBlog <= 0 {
		limitPerBlog = 5
	}
	var mu sync.Mutex
	var out FeedResult
	var wg sync.WaitGroup

	sem := make(chan struct{}, 6)
	for _, sub := range subs {
		wg.Add(1)
		go func(s Subscription) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			blogTitle := s.Title
			if blogTitle == "" {
				blogTitle = s.Domain
			}
			var meta *protocol.BlogMeta
			if metaRes, err := r.GetBlogMeta(ctx, s.Domain); err == nil {
				meta = &metaRes.Meta
				if meta.Title != "" {
					blogTitle = meta.Title
				}
				// TOFU key continuity check
				if s.PinnedKey != "" && meta.PublicKey != "" && meta.PublicKey != s.PinnedKey {
					if meta.PrevPublicKey == s.PinnedKey {
						mu.Lock()
						out.Warnings = append(out.Warnings, fmt.Sprintf("%s rotated signing key (continuity verified via pk_prev)", s.Domain))
						mu.Unlock()
					} else {
						mu.Lock()
						out.Warnings = append(out.Warnings, fmt.Sprintf("SECURITY WARNING: %s changed signing key unexpectedly without pk_prev continuity!", s.Domain))
						mu.Unlock()
					}
				}
			}

			arch, err := r.GetArchive(ctx, s.Domain)
			if err != nil {
				// Fallback to _latest if archive is unavailable
				latestRes, lerr := r.GetLatest(ctx, s.Domain)
				if lerr != nil {
					mu.Lock()
					out.Errors = append(out.Errors, fmt.Sprintf("%s: %v", s.Domain, err))
					mu.Unlock()
					return
				}
				arch.Entries = []protocol.ArchiveEntry{{
					ID:        latestRes.Latest.ID,
					Timestamp: latestRes.Latest.Timestamp,
					Title:     latestRes.Latest.Title,
				}}
			}

			count := len(arch.Entries)
			if count > limitPerBlog {
				count = limitPerBlog
			}
			var localItems []FeedItem
			for i := 0; i < count; i++ {
				e := arch.Entries[i]
				item := FeedItem{
					Domain:    s.Domain,
					BlogTitle: blogTitle,
					PostID:    e.ID,
					Title:     e.Title,
					Timestamp: e.Timestamp,
				}
				if meta != nil {
					item.Author = meta.Author
				}
				if includeBody {
					if post, perr := r.ReadPost(ctx, s.Domain, e.ID); perr == nil {
						item.Body = post.Body
						item.Summary = post.Manifest.Summary
						if post.Manifest.Author != "" {
							item.Author = post.Manifest.Author
						}
					} else {
						mu.Lock()
						out.Warnings = append(out.Warnings, fmt.Sprintf("%s/%s: %v", s.Domain, e.ID, perr))
						mu.Unlock()
					}
				}
				localItems = append(localItems, item)
			}

			mu.Lock()
			out.Items = append(out.Items, localItems...)
			mu.Unlock()
		}(sub)
	}
	wg.Wait()

	sort.Slice(out.Items, func(i, j int) bool {
		if !out.Items[i].Timestamp.Equal(out.Items[j].Timestamp) {
			return out.Items[i].Timestamp.After(out.Items[j].Timestamp)
		}
		return out.Items[i].Domain < out.Items[j].Domain
	})
	return out
}

// Atom 1.0 XML generation (local, zero HTTP required)

type atomFeed struct {
	XMLName xml.Name    `xml:"http://www.w3.org/2005/Atom feed"`
	Title   string      `xml:"title"`
	ID      string      `xml:"id"`
	Updated string      `xml:"updated"`
	Entries []atomEntry `xml:"entry"`
}

type atomEntry struct {
	Title   string       `xml:"title"`
	ID      string       `xml:"id"`
	Updated string       `xml:"updated"`
	Author  *atomAuthor  `xml:"author,omitempty"`
	Summary string       `xml:"summary,omitempty"`
	Content *atomContent `xml:"content,omitempty"`
}

type atomAuthor struct {
	Name string `xml:"name"`
}

type atomContent struct {
	Type string `xml:"type,attr"`
	Body string `xml:",chardata"`
}

func GenerateAtomFeed(title, feedID string, items []FeedItem) ([]byte, error) {
	updated := time.Now().UTC()
	if len(items) > 0 {
		updated = items[0].Timestamp.UTC()
	}
	feed := atomFeed{
		Title:   title,
		ID:      feedID,
		Updated: updated.Format(time.RFC3339),
	}
	for _, it := range items {
		entry := atomEntry{
			Title:   it.Title,
			ID:      fmt.Sprintf("urn:dnsblog:%s:%s", it.Domain, it.PostID),
			Updated: it.Timestamp.UTC().Format(time.RFC3339),
			Summary: it.Summary,
		}
		author := it.Author
		if author == "" {
			author = it.BlogTitle
		}
		if author != "" {
			entry.Author = &atomAuthor{Name: author}
		}
		if it.Body != "" {
			entry.Content = &atomContent{Type: "text", Body: it.Body}
		}
		feed.Entries = append(feed.Entries, entry)
	}
	body, err := xml.MarshalIndent(feed, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), body...), nil
}

// RSS 2.0 XML generation (local, zero HTTP required)

type rssDoc struct {
	XMLName xml.Name   `xml:"rss"`
	Version string     `xml:"version,attr"`
	Channel rssChannel `xml:"channel"`
}

type rssChannel struct {
	Title       string    `xml:"title"`
	Link        string    `xml:"link"`
	Description string    `xml:"description"`
	Generator   string    `xml:"generator"`
	Items       []rssItem `xml:"item"`
}

type rssItem struct {
	Title       string  `xml:"title"`
	GUID        rssGUID `xml:"guid"`
	PubDate     string  `xml:"pubDate"`
	Author      string  `xml:"author,omitempty"`
	Description string  `xml:"description"`
}

type rssGUID struct {
	IsPermaLink bool   `xml:"isPermaLink,attr"`
	Value       string `xml:",chardata"`
}

func GenerateRSSFeed(title, description string, items []FeedItem) ([]byte, error) {
	doc := rssDoc{
		Version: "2.0",
		Channel: rssChannel{
			Title:       title,
			Link:        "dns://_blog",
			Description: description,
			Generator:   "dnsblog (DNSBLOG/1)",
		},
	}
	for _, it := range items {
		desc := it.Body
		if desc == "" {
			desc = it.Summary
		}
		if desc == "" {
			desc = fmt.Sprintf("Published via DNS at %s._post._blog.%s", it.PostID, it.Domain)
		}
		doc.Channel.Items = append(doc.Channel.Items, rssItem{
			Title: it.Title,
			GUID: rssGUID{
				IsPermaLink: false,
				Value:       fmt.Sprintf("urn:dnsblog:%s:%s", it.Domain, it.PostID),
			},
			PubDate:     it.Timestamp.UTC().Format(time.RFC1123Z),
			Author:      it.Author,
			Description: desc,
		})
	}
	body, err := xml.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), body...), nil
}
