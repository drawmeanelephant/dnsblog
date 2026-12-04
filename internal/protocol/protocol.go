package protocol

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	ProtocolVersion        = "dnsblog/1"
	MaxTXTStringLen        = 255
	DefaultChunkDataSize   = 900
	DefaultArchivePageSize = 8
	DefaultTTLImmutable    = 86400
	DefaultTTLMutable      = 300

	EncodingBase64URL     = "b64u"
	EncodingZlibBase64URL = "zlib+b64u"

	ContentTypeMarkdown = "text/markdown"
	ContentTypePlain    = "text/plain"

	DefaultMaxPostSize      = 256 * 1024
	DefaultMaxChunks        = 256
	DefaultMaxPartsPerChunk = 16
	DefaultMaxArchivePages  = 64
	DefaultMaxQueries       = 300
	DefaultMaxResponseBytes = 64 * 1024
)

type Limits struct {
	MaxPostSize      int
	MaxChunks        int
	MaxPartsPerChunk int
	MaxArchivePages  int
	MaxQueries       int
	MaxResponseBytes int
}

func DefaultLimits() Limits {
	return Limits{
		MaxPostSize:      DefaultMaxPostSize,
		MaxChunks:        DefaultMaxChunks,
		MaxPartsPerChunk: DefaultMaxPartsPerChunk,
		MaxArchivePages:  DefaultMaxArchivePages,
		MaxQueries:       DefaultMaxQueries,
		MaxResponseBytes: DefaultMaxResponseBytes,
	}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxPostSize <= 0 {
		l.MaxPostSize = d.MaxPostSize
	}
	if l.MaxChunks <= 0 {
		l.MaxChunks = d.MaxChunks
	}
	if l.MaxPartsPerChunk <= 0 {
		l.MaxPartsPerChunk = d.MaxPartsPerChunk
	}
	if l.MaxArchivePages <= 0 {
		l.MaxArchivePages = d.MaxArchivePages
	}
	if l.MaxQueries <= 0 {
		l.MaxQueries = d.MaxQueries
	}
	if l.MaxResponseBytes <= 0 {
		l.MaxResponseBytes = d.MaxResponseBytes
	}
	return l
}

func NormalizeDomain(domain string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(domain))
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return "", fmt.Errorf("domain is empty")
	}
	if len(d) > 253 {
		return "", fmt.Errorf("domain %q exceeds 253 characters", d)
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("domain %q must contain at least two labels", d)
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return "", fmt.Errorf("invalid label %q in domain %q", lbl, d)
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", fmt.Errorf("label %q cannot start or end with hyphen", lbl)
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return "", fmt.Errorf("invalid character %q in domain label %q", c, lbl)
			}
		}
	}
	return d, nil
}

func ValidatePostID(id string) error {
	if len(id) == 0 || len(id) > 63 {
		return fmt.Errorf("post-id %q must be 1..63 characters", id)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' {
			return fmt.Errorf("post-id %q contains invalid character %q (allowed: a-z, 0-9, -)", id, c)
		}
		if (i == 0 || i == len(id)-1) && !isAlphaNum {
			return fmt.Errorf("post-id %q must start and end with alphanumeric character", id)
		}
	}
	return nil
}

func BlogRecordName(domain string) string {
	return "_blog." + strings.TrimSuffix(strings.ToLower(domain), ".")
}

func LatestRecordName(domain string) string {
	return "_latest._blog." + strings.TrimSuffix(strings.ToLower(domain), ".")
}

func IndexRecordName(domain string) string {
	return "_index._blog." + strings.TrimSuffix(strings.ToLower(domain), ".")
}

func IndexPageRecordName(domain string, page int) string {
	return fmt.Sprintf("_p%d._index._blog.%s", page, strings.TrimSuffix(strings.ToLower(domain), "."))
}

func PostManifestRecordName(domain, postID string) string {
	return fmt.Sprintf("%s._post._blog.%s", strings.ToLower(postID), strings.TrimSuffix(strings.ToLower(domain), "."))
}

func PostChunkRecordName(domain, postID string, chunkIndex int) string {
	return fmt.Sprintf("c%d.%s._post._blog.%s", chunkIndex, strings.ToLower(postID), strings.TrimSuffix(strings.ToLower(domain), "."))
}

func IsManagedName(name, domain string) bool {
	n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	root := BlogRecordName(domain)
	return n == root || strings.HasSuffix(n, "."+root)
}

type BlogMeta struct {
	Version       string `json:"version"`
	Title         string `json:"title"`
	Description   string `json:"description,omitempty"`
	Author        string `json:"author,omitempty"`
	Lang          string `json:"lang,omitempty"`
	URL           string `json:"url,omitempty"`
	PublicKey     string `json:"pk,omitempty"`
	PrevPublicKey string `json:"pk_prev,omitempty"`
}

func (b BlogMeta) Encode() string {
	v := b.Version
	if v == "" {
		v = ProtocolVersion
	}
	return FormatKV([]KV{
		{Key: "v", Value: v},
		{Key: "title", Value: EscapeValue(b.Title)},
		{Key: "desc", Value: EscapeValue(b.Description)},
		{Key: "author", Value: EscapeValue(b.Author)},
		{Key: "lang", Value: EscapeValue(b.Lang)},
		{Key: "url", Value: EscapeValue(b.URL)},
		{Key: "pk", Value: b.PublicKey},
		{Key: "pk_prev", Value: b.PrevPublicKey},
	})
}

func ParseBlogMeta(raw string) (BlogMeta, error) {
	fields, err := ParseKV(raw)
	if err != nil {
		return BlogMeta{}, fmt.Errorf("parse blog meta: %w", err)
	}
	if fields["v"] != ProtocolVersion {
		return BlogMeta{}, fmt.Errorf("unsupported protocol version %q", fields["v"])
	}
	title, err := UnescapeValue(fields["title"])
	if err != nil || title == "" {
		return BlogMeta{}, fmt.Errorf("invalid or missing title")
	}
	desc, err := UnescapeValue(fields["desc"])
	if err != nil {
		return BlogMeta{}, fmt.Errorf("invalid desc: %w", err)
	}
	author, err := UnescapeValue(fields["author"])
	if err != nil {
		return BlogMeta{}, fmt.Errorf("invalid author: %w", err)
	}
	lang, err := UnescapeValue(fields["lang"])
	if err != nil {
		return BlogMeta{}, fmt.Errorf("invalid lang: %w", err)
	}
	urlStr, err := UnescapeValue(fields["url"])
	if err != nil {
		return BlogMeta{}, fmt.Errorf("invalid url: %w", err)
	}
	meta := BlogMeta{
		Version:       fields["v"],
		Title:         title,
		Description:   desc,
		Author:        author,
		Lang:          lang,
		URL:           urlStr,
		PublicKey:     fields["pk"],
		PrevPublicKey: fields["pk_prev"],
	}
	if meta.PublicKey != "" {
		if _, _, err := ParsePublicKeyField(meta.PublicKey); err != nil {
			return BlogMeta{}, fmt.Errorf("invalid pk: %w", err)
		}
	}
	if meta.PrevPublicKey != "" {
		if _, _, err := ParsePublicKeyField(meta.PrevPublicKey); err != nil {
			return BlogMeta{}, fmt.Errorf("invalid pk_prev: %w", err)
		}
	}
	return meta, nil
}

type LatestPointer struct {
	Version   string    `json:"version"`
	ID        string    `json:"id"`
	Timestamp time.Time `json:"ts"`
	Title     string    `json:"title"`
	SHA256    string    `json:"sha256"`
	Seq       uint64    `json:"seq"`
}

func (l LatestPointer) Encode() string {
	v := l.Version
	if v == "" {
		v = ProtocolVersion
	}
	return FormatKV([]KV{
		{Key: "v", Value: v},
		{Key: "id", Value: l.ID},
		{Key: "ts", Value: l.Timestamp.UTC().Format(time.RFC3339)},
		{Key: "title", Value: EscapeValue(l.Title)},
		{Key: "sha256", Value: strings.ToLower(l.SHA256)},
		{Key: "seq", Value: strconv.FormatUint(l.Seq, 10)},
	})
}

func ParseLatestPointer(raw string) (LatestPointer, error) {
	fields, err := ParseKV(raw)
	if err != nil {
		return LatestPointer{}, fmt.Errorf("parse latest pointer: %w", err)
	}
	if fields["v"] != ProtocolVersion {
		return LatestPointer{}, fmt.Errorf("unsupported protocol version %q", fields["v"])
	}
	id := fields["id"]
	if err := ValidatePostID(id); err != nil {
		return LatestPointer{}, err
	}
	ts, err := time.Parse(time.RFC3339, fields["ts"])
	if err != nil {
		return LatestPointer{}, fmt.Errorf("invalid ts %q: %w", fields["ts"], err)
	}
	title, err := UnescapeValue(fields["title"])
	if err != nil {
		return LatestPointer{}, fmt.Errorf("invalid title: %w", err)
	}
	sha := strings.ToLower(fields["sha256"])
	if err := validateSHA256Hex(sha); err != nil {
		return LatestPointer{}, err
	}
	var seq uint64
	if fields["seq"] != "" {
		seq, err = strconv.ParseUint(fields["seq"], 10, 64)
		if err != nil {
			return LatestPointer{}, fmt.Errorf("invalid seq: %w", err)
		}
	}
	return LatestPointer{
		Version:   fields["v"],
		ID:        id,
		Timestamp: ts.UTC(),
		Title:     title,
		SHA256:    sha,
		Seq:       seq,
	}, nil
}

type ArchiveIndex struct {
	Version string    `json:"version"`
	Pages   int       `json:"pages"`
	Total   int       `json:"total"`
	Seq     uint64    `json:"seq"`
	Updated time.Time `json:"updated"`
}

func (a ArchiveIndex) Encode() string {
	v := a.Version
	if v == "" {
		v = ProtocolVersion
	}
	return FormatKV([]KV{
		{Key: "v", Value: v},
		{Key: "pages", Value: strconv.Itoa(a.Pages)},
		{Key: "total", Value: strconv.Itoa(a.Total)},
		{Key: "seq", Value: strconv.FormatUint(a.Seq, 10)},
		{Key: "updated", Value: a.Updated.UTC().Format(time.RFC3339)},
	})
}

func ParseArchiveIndex(raw string) (ArchiveIndex, error) {
	fields, err := ParseKV(raw)
	if err != nil {
		return ArchiveIndex{}, fmt.Errorf("parse archive index: %w", err)
	}
	if fields["v"] != ProtocolVersion {
		return ArchiveIndex{}, fmt.Errorf("unsupported protocol version %q", fields["v"])
	}
	pages, err := strconv.Atoi(fields["pages"])
	if err != nil || pages < 0 {
		return ArchiveIndex{}, fmt.Errorf("invalid pages %q", fields["pages"])
	}
	total, err := strconv.Atoi(fields["total"])
	if err != nil || total < 0 {
		return ArchiveIndex{}, fmt.Errorf("invalid total %q", fields["total"])
	}
	var seq uint64
	if fields["seq"] != "" {
		seq, err = strconv.ParseUint(fields["seq"], 10, 64)
		if err != nil {
			return ArchiveIndex{}, fmt.Errorf("invalid seq: %w", err)
		}
	}
	var updated time.Time
	if fields["updated"] != "" {
		updated, err = time.Parse(time.RFC3339, fields["updated"])
		if err != nil {
			return ArchiveIndex{}, fmt.Errorf("invalid updated: %w", err)
		}
	}
	return ArchiveIndex{
		Version: fields["v"],
		Pages:   pages,
		Total:   total,
		Seq:     seq,
		Updated: updated.UTC(),
	}, nil
}

type ArchiveEntry struct {
	ID        string    `json:"id"`
	Timestamp time.Time `json:"ts"`
	Title     string    `json:"title"`
}

type ArchivePage struct {
	Version string         `json:"version"`
	Page    int            `json:"page"`
	Seq     uint64         `json:"seq"`
	Entries []ArchiveEntry `json:"entries"`
}

func (p ArchivePage) Encode() string {
	v := p.Version
	if v == "" {
		v = ProtocolVersion
	}
	pairs := []KV{
		{Key: "v", Value: v},
		{Key: "page", Value: strconv.Itoa(p.Page)},
		{Key: "seq", Value: strconv.FormatUint(p.Seq, 10)},
		{Key: "n", Value: strconv.Itoa(len(p.Entries))},
	}
	for i, e := range p.Entries {
		val := fmt.Sprintf("%s|%s|%s", e.ID, e.Timestamp.UTC().Format(time.RFC3339), EscapeValue(e.Title))
		pairs = append(pairs, KV{Key: fmt.Sprintf("e%d", i), Value: val})
	}
	return FormatKV(pairs)
}

func ParseArchivePageRRSet(txts []string, expectedPage int) (ArchivePage, error) {
	type indexedEntry struct {
		idx   int
		entry ArchiveEntry
	}
	var found bool
	var seq uint64
	seen := make(map[int]ArchiveEntry)
	expectedTotal := -1

	for _, raw := range txts {
		fields, err := ParseKV(raw)
		if err != nil {
			continue
		}
		if fields["v"] != ProtocolVersion {
			continue
		}
		pageNum, err := strconv.Atoi(fields["page"])
		if err != nil || pageNum != expectedPage {
			continue
		}
		found = true
		if fields["seq"] != "" {
			s, err := strconv.ParseUint(fields["seq"], 10, 64)
			if err != nil {
				return ArchivePage{}, fmt.Errorf("invalid archive page seq: %w", err)
			}
			seq = s
		}
		if fields["n"] != "" {
			n, err := strconv.Atoi(fields["n"])
			if err != nil || n < 0 {
				return ArchivePage{}, fmt.Errorf("invalid archive page count n=%q", fields["n"])
			}
			if expectedTotal >= 0 && expectedTotal != n {
				return ArchivePage{}, fmt.Errorf("conflicting entry counts in archive page %d (%d vs %d)", expectedPage, expectedTotal, n)
			}
			expectedTotal = n
		}
		for k, v := range fields {
			if !strings.HasPrefix(k, "e") || len(k) < 2 {
				continue
			}
			idx, err := strconv.Atoi(k[1:])
			if err != nil || idx < 0 {
				return ArchivePage{}, fmt.Errorf("invalid archive entry key %q", k)
			}
			parts := strings.SplitN(v, "|", 3)
			if len(parts) != 3 {
				return ArchivePage{}, fmt.Errorf("malformed archive entry %s", k)
			}
			if err := ValidatePostID(parts[0]); err != nil {
				return ArchivePage{}, fmt.Errorf("invalid post-id in %s: %w", k, err)
			}
			ts, err := time.Parse(time.RFC3339, parts[1])
			if err != nil {
				return ArchivePage{}, fmt.Errorf("invalid timestamp in %s: %w", k, err)
			}
			title, err := UnescapeValue(parts[2])
			if err != nil {
				return ArchivePage{}, fmt.Errorf("invalid title in %s: %w", k, err)
			}
			entry := ArchiveEntry{ID: parts[0], Timestamp: ts.UTC(), Title: title}
			if prev, exists := seen[idx]; exists && prev != entry {
				return ArchivePage{}, fmt.Errorf("conflicting duplicate archive entry e%d", idx)
			}
			seen[idx] = entry
		}
	}
	if !found {
		return ArchivePage{}, fmt.Errorf("no valid dnsblog/1 archive page record found for page %d", expectedPage)
	}
	items := make([]indexedEntry, 0, len(seen))
	for idx, entry := range seen {
		items = append(items, indexedEntry{idx: idx, entry: entry})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].idx < items[j].idx })

	if expectedTotal >= 0 && len(items) != expectedTotal {
		return ArchivePage{}, fmt.Errorf("archive page %d incomplete: expected %d entries, got %d", expectedPage, expectedTotal, len(items))
	}
	entries := make([]ArchiveEntry, 0, len(items))
	for i, it := range items {
		if it.idx != i {
			return ArchivePage{}, fmt.Errorf("archive page %d missing entry e%d", expectedPage, i)
		}
		entries = append(entries, it.entry)
	}
	return ArchivePage{
		Version: ProtocolVersion,
		Page:    expectedPage,
		Seq:     seq,
		Entries: entries,
	}, nil
}

type PostManifest struct {
	Version        string    `json:"version"`
	ID             string    `json:"id"`
	Title          string    `json:"title"`
	Timestamp      time.Time `json:"ts"`
	Author         string    `json:"author,omitempty"`
	Summary        string    `json:"summary,omitempty"`
	Tags           []string  `json:"tags,omitempty"`
	ContentType    string    `json:"ct"`
	Encoding       string    `json:"enc"`
	Chunks         int       `json:"chunks"`
	Size           int       `json:"size"`
	CompressedSize int       `json:"csize"`
	SHA256         string    `json:"sha256"`
	KeyID          string    `json:"kid,omitempty"`
	Signature      string    `json:"sig,omitempty"`
	Replaces       string    `json:"replaces,omitempty"`
}

func (m PostManifest) Encode() string {
	v := m.Version
	if v == "" {
		v = ProtocolVersion
	}
	ct := m.ContentType
	if ct == "" {
		ct = ContentTypeMarkdown
	}
	var encodedTags string
	if len(m.Tags) > 0 {
		escaped := make([]string, len(m.Tags))
		for i, t := range m.Tags {
			escaped[i] = EscapeValue(strings.ReplaceAll(t, ",", ""))
		}
		encodedTags = strings.Join(escaped, ",")
	}
	return FormatKV([]KV{
		{Key: "v", Value: v},
		{Key: "id", Value: m.ID},
		{Key: "title", Value: EscapeValue(m.Title)},
		{Key: "ts", Value: m.Timestamp.UTC().Format(time.RFC3339)},
		{Key: "author", Value: EscapeValue(m.Author)},
		{Key: "summary", Value: EscapeValue(m.Summary)},
		{Key: "tags", Value: encodedTags},
		{Key: "ct", Value: ct},
		{Key: "enc", Value: m.Encoding},
		{Key: "chunks", Value: strconv.Itoa(m.Chunks)},
		{Key: "size", Value: strconv.Itoa(m.Size)},
		{Key: "csize", Value: strconv.Itoa(m.CompressedSize)},
		{Key: "sha256", Value: strings.ToLower(m.SHA256)},
		{Key: "kid", Value: m.KeyID},
		{Key: "sig", Value: m.Signature},
		{Key: "replaces", Value: m.Replaces},
	})
}

func ParsePostManifest(raw string, expectedID string) (PostManifest, error) {
	fields, err := ParseKV(raw)
	if err != nil {
		return PostManifest{}, fmt.Errorf("parse post manifest: %w", err)
	}
	if fields["v"] != ProtocolVersion {
		return PostManifest{}, fmt.Errorf("unsupported protocol version %q", fields["v"])
	}
	id := fields["id"]
	if err := ValidatePostID(id); err != nil {
		return PostManifest{}, err
	}
	if expectedID != "" && id != expectedID {
		return PostManifest{}, fmt.Errorf("manifest id %q does not match queried post-id %q", id, expectedID)
	}
	title, err := UnescapeValue(fields["title"])
	if err != nil || title == "" {
		return PostManifest{}, fmt.Errorf("invalid or missing manifest title")
	}
	ts, err := time.Parse(time.RFC3339, fields["ts"])
	if err != nil {
		return PostManifest{}, fmt.Errorf("invalid manifest timestamp %q: %w", fields["ts"], err)
	}
	author, err := UnescapeValue(fields["author"])
	if err != nil {
		return PostManifest{}, fmt.Errorf("invalid author: %w", err)
	}
	summary, err := UnescapeValue(fields["summary"])
	if err != nil {
		return PostManifest{}, fmt.Errorf("invalid summary: %w", err)
	}
	var tags []string
	if fields["tags"] != "" {
		for _, t := range strings.Split(fields["tags"], ",") {
			ut, err := UnescapeValue(t)
			if err != nil {
				return PostManifest{}, fmt.Errorf("invalid tag: %w", err)
			}
			ut = strings.TrimSpace(ut)
			if ut != "" {
				tags = append(tags, ut)
			}
		}
	}
	ct := fields["ct"]
	if ct == "" {
		ct = ContentTypeMarkdown
	}
	if ct != ContentTypeMarkdown && ct != ContentTypePlain {
		return PostManifest{}, fmt.Errorf("unsupported content type %q", ct)
	}
	enc := fields["enc"]
	if enc != EncodingBase64URL && enc != EncodingZlibBase64URL {
		return PostManifest{}, fmt.Errorf("unsupported encoding %q", enc)
	}
	chunks, err := strconv.Atoi(fields["chunks"])
	if err != nil || chunks < 0 {
		return PostManifest{}, fmt.Errorf("invalid chunks %q", fields["chunks"])
	}
	size, err := strconv.Atoi(fields["size"])
	if err != nil || size < 0 {
		return PostManifest{}, fmt.Errorf("invalid size %q", fields["size"])
	}
	csize, err := strconv.Atoi(fields["csize"])
	if err != nil || csize < 0 {
		return PostManifest{}, fmt.Errorf("invalid csize %q", fields["csize"])
	}
	sha := strings.ToLower(fields["sha256"])
	if err := validateSHA256Hex(sha); err != nil {
		return PostManifest{}, err
	}
	replaces := fields["replaces"]
	if replaces != "" {
		if err := ValidatePostID(replaces); err != nil {
			return PostManifest{}, fmt.Errorf("invalid replaces post-id: %w", err)
		}
	}
	return PostManifest{
		Version:        fields["v"],
		ID:             id,
		Title:          title,
		Timestamp:      ts.UTC(),
		Author:         author,
		Summary:        summary,
		Tags:           tags,
		ContentType:    ct,
		Encoding:       enc,
		Chunks:         chunks,
		Size:           size,
		CompressedSize: csize,
		SHA256:         sha,
		KeyID:          fields["kid"],
		Signature:      fields["sig"],
		Replaces:       replaces,
	}, nil
}

type ChunkPart struct {
	Version    string
	ChunkIndex int
	PartIndex  int
	PartCount  int
	Data       string
}

func (c ChunkPart) Encode() string {
	v := c.Version
	if v == "" {
		v = ProtocolVersion
	}
	return FormatKV([]KV{
		{Key: "v", Value: v},
		{Key: "i", Value: strconv.Itoa(c.ChunkIndex)},
		{Key: "p", Value: fmt.Sprintf("%d/%d", c.PartIndex, c.PartCount)},
		{Key: "d", Value: c.Data},
	})
}

func ParseChunkPart(raw string) (ChunkPart, error) {
	fields, err := ParseKV(raw)
	if err != nil {
		return ChunkPart{}, err
	}
	if fields["v"] != ProtocolVersion {
		return ChunkPart{}, fmt.Errorf("unsupported protocol version %q", fields["v"])
	}
	idx, err := strconv.Atoi(fields["i"])
	if err != nil || idx < 0 {
		return ChunkPart{}, fmt.Errorf("invalid chunk index %q", fields["i"])
	}
	pParts := strings.Split(fields["p"], "/")
	if len(pParts) != 2 {
		return ChunkPart{}, fmt.Errorf("invalid part spec %q", fields["p"])
	}
	partIdx, err1 := strconv.Atoi(pParts[0])
	partCount, err2 := strconv.Atoi(pParts[1])
	if err1 != nil || err2 != nil || partCount <= 0 || partIdx < 0 || partIdx >= partCount {
		return ChunkPart{}, fmt.Errorf("invalid part range %q", fields["p"])
	}
	data := fields["d"]
	if data == "" {
		return ChunkPart{}, fmt.Errorf("empty chunk data")
	}
	return ChunkPart{
		Version:    fields["v"],
		ChunkIndex: idx,
		PartIndex:  partIdx,
		PartCount:  partCount,
		Data:       data,
	}, nil
}

func validateSHA256Hex(s string) error {
	if len(s) != 64 {
		return fmt.Errorf("invalid sha256 length %d (expected 64 hex chars)", len(s))
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return fmt.Errorf("invalid hex character %q in sha256", c)
		}
	}
	return nil
}
