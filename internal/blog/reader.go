package blog

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/drawmeanelephant/dnsblog/internal/dnsclient"
	"github.com/drawmeanelephant/dnsblog/internal/protocol"
)

type TXTLookup interface {
	LookupTXT(ctx context.Context, name string) (dnsclient.TXTResult, error)
}

type Reader struct {
	Lookup       TXTLookup
	Limits       protocol.Limits
	TotalTimeout time.Duration
}

func NewReader(lookup TXTLookup) *Reader {
	return &Reader{
		Lookup:       lookup,
		Limits:       protocol.DefaultLimits(),
		TotalTimeout: 30 * time.Second,
	}
}

type queryBudget struct {
	limit int
	used  atomic.Int64
}

func (b *queryBudget) take(name string) error {
	n := int(b.used.Add(1))
	if b.limit > 0 && n > b.limit {
		return fmt.Errorf("DNS query budget exceeded (%d/%d) before querying %s", n, b.limit, name)
	}
	return nil
}

func (r *Reader) limits() protocol.Limits {
	l := r.Limits
	d := protocol.DefaultLimits()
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

func (r *Reader) withOpTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return ctx, func() {}
	}
	d := r.TotalTimeout
	if d <= 0 {
		d = 30 * time.Second
	}
	return context.WithTimeout(ctx, d)
}

func (r *Reader) lookupWithBudget(ctx context.Context, budget *queryBudget, name string) (dnsclient.TXTResult, error) {
	if err := budget.take(name); err != nil {
		return dnsclient.TXTResult{}, err
	}
	return r.Lookup.LookupTXT(ctx, name)
}

type BlogMetaResult struct {
	Domain            string            `json:"domain"`
	Meta              protocol.BlogMeta `json:"meta"`
	TTL               uint32            `json:"ttl"`
	AuthenticatedData bool              `json:"dnssec_ad"`
	UsedTCP           bool              `json:"used_tcp"`
}

func (r *Reader) GetBlogMeta(ctx context.Context, domain string) (BlogMetaResult, error) {
	norm, err := protocol.NormalizeDomain(domain)
	if err != nil {
		return BlogMetaResult{}, err
	}
	ctx, cancel := r.withOpTimeout(ctx)
	defer cancel()
	budget := &queryBudget{limit: r.limits().MaxQueries}
	return r.getBlogMeta(ctx, budget, norm)
}

func (r *Reader) getBlogMeta(ctx context.Context, budget *queryBudget, domain string) (BlogMetaResult, error) {
	res, err := r.lookupWithBudget(ctx, budget, protocol.BlogRecordName(domain))
	if err != nil {
		return BlogMetaResult{}, fmt.Errorf("fetch %s: %w", protocol.BlogRecordName(domain), err)
	}
	var lastErr error
	for _, rec := range res.Records {
		meta, err := protocol.ParseBlogMeta(rec.Value)
		if err == nil {
			return BlogMetaResult{
				Domain:            domain,
				Meta:              meta,
				TTL:               rec.TTL,
				AuthenticatedData: res.AuthenticatedData,
				UsedTCP:           res.UsedTCP,
			}, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return BlogMetaResult{}, fmt.Errorf("no valid dnsblog/1 metadata at _blog.%s: %w", domain, lastErr)
	}
	return BlogMetaResult{}, fmt.Errorf("no TXT records at _blog.%s", domain)
}

type LatestResult struct {
	Domain            string                 `json:"domain"`
	Latest            protocol.LatestPointer `json:"latest"`
	TTL               uint32                 `json:"ttl"`
	AuthenticatedData bool                   `json:"dnssec_ad"`
	UsedTCP           bool                   `json:"used_tcp"`
}

func (r *Reader) GetLatest(ctx context.Context, domain string) (LatestResult, error) {
	norm, err := protocol.NormalizeDomain(domain)
	if err != nil {
		return LatestResult{}, err
	}
	ctx, cancel := r.withOpTimeout(ctx)
	defer cancel()
	budget := &queryBudget{limit: r.limits().MaxQueries}
	return r.getLatest(ctx, budget, norm)
}

func (r *Reader) getLatest(ctx context.Context, budget *queryBudget, domain string) (LatestResult, error) {
	name := protocol.LatestRecordName(domain)
	res, err := r.lookupWithBudget(ctx, budget, name)
	if err != nil {
		return LatestResult{}, fmt.Errorf("fetch %s: %w", name, err)
	}
	var lastErr error
	for _, rec := range res.Records {
		latest, err := protocol.ParseLatestPointer(rec.Value)
		if err == nil {
			return LatestResult{
				Domain:            domain,
				Latest:            latest,
				TTL:               rec.TTL,
				AuthenticatedData: res.AuthenticatedData,
				UsedTCP:           res.UsedTCP,
			}, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return LatestResult{}, fmt.Errorf("no valid dnsblog/1 latest pointer at %s: %w", name, lastErr)
	}
	return LatestResult{}, fmt.Errorf("no TXT records at %s", name)
}

type ArchiveResult struct {
	Domain            string                  `json:"domain"`
	Index             protocol.ArchiveIndex   `json:"index"`
	Entries           []protocol.ArchiveEntry `json:"entries"`
	Warnings          []string                `json:"warnings,omitempty"`
	AuthenticatedData bool                    `json:"dnssec_ad"`
	QueriesUsed       int                     `json:"queries_used"`
}

func (r *Reader) GetArchive(ctx context.Context, domain string) (ArchiveResult, error) {
	norm, err := protocol.NormalizeDomain(domain)
	if err != nil {
		return ArchiveResult{}, err
	}
	ctx, cancel := r.withOpTimeout(ctx)
	defer cancel()
	budget := &queryBudget{limit: r.limits().MaxQueries}
	return r.getArchive(ctx, budget, norm)
}

func (r *Reader) getArchive(ctx context.Context, budget *queryBudget, domain string) (ArchiveResult, error) {
	limits := r.limits()
	idxName := protocol.IndexRecordName(domain)
	res, err := r.lookupWithBudget(ctx, budget, idxName)
	if err != nil {
		return ArchiveResult{}, fmt.Errorf("fetch %s: %w", idxName, err)
	}
	var idx protocol.ArchiveIndex
	var parsed bool
	var lastErr error
	for _, rec := range res.Records {
		if a, err := protocol.ParseArchiveIndex(rec.Value); err == nil {
			idx = a
			parsed = true
			break
		} else {
			lastErr = err
		}
	}
	if !parsed {
		return ArchiveResult{}, fmt.Errorf("no valid archive index at %s: %w", idxName, lastErr)
	}
	if idx.Pages > limits.MaxArchivePages {
		return ArchiveResult{}, fmt.Errorf("archive page count %d exceeds limit %d", idx.Pages, limits.MaxArchivePages)
	}

	allAD := res.AuthenticatedData
	var entries []protocol.ArchiveEntry
	var warnings []string

	for page := 0; page < idx.Pages; page++ {
		pageName := protocol.IndexPageRecordName(domain, page)
		pageRes, err := r.lookupWithBudget(ctx, budget, pageName)
		if err != nil {
			return ArchiveResult{}, fmt.Errorf("fetch archive page %s: %w", pageName, err)
		}
		if !pageRes.AuthenticatedData {
			allAD = false
		}
		txts := make([]string, len(pageRes.Records))
		for i, rec := range pageRes.Records {
			txts[i] = rec.Value
		}
		parsedPage, err := protocol.ParseArchivePageRRSet(txts, page)
		if err != nil {
			return ArchiveResult{}, fmt.Errorf("parse archive page %s: %w", pageName, err)
		}
		if idx.Seq > 0 && parsedPage.Seq > 0 && parsedPage.Seq != idx.Seq {
			warnings = append(warnings, fmt.Sprintf("archive page _p%d has seq=%d while _index has seq=%d (possible stale DNS cache)", page, parsedPage.Seq, idx.Seq))
		}
		entries = append(entries, parsedPage.Entries...)
	}

	if idx.Total != len(entries) {
		warnings = append(warnings, fmt.Sprintf("archive index declares total=%d posts but pages contained %d entries (possible propagation skew)", idx.Total, len(entries)))
	}

	return ArchiveResult{
		Domain:            domain,
		Index:             idx,
		Entries:           entries,
		Warnings:          warnings,
		AuthenticatedData: allAD,
		QueriesUsed:       int(budget.used.Load()),
	}, nil
}

type PostResult struct {
	Domain            string                         `json:"domain"`
	Blog              *protocol.BlogMeta             `json:"blog,omitempty"`
	Manifest          protocol.PostManifest          `json:"manifest"`
	Body              string                         `json:"body"`
	SHA256Verified    bool                           `json:"sha256_verified"`
	Signature         protocol.SignatureVerification `json:"signature"`
	AuthenticatedData bool                           `json:"dnssec_ad"`
	UsedTCP           bool                           `json:"used_tcp"`
	QueriesUsed       int                            `json:"queries_used"`
	Warnings          []string                       `json:"warnings,omitempty"`
}

func (r *Reader) ReadPost(ctx context.Context, domain, postID string) (PostResult, error) {
	norm, err := protocol.NormalizeDomain(domain)
	if err != nil {
		return PostResult{}, err
	}
	ctx, cancel := r.withOpTimeout(ctx)
	defer cancel()
	budget := &queryBudget{limit: r.limits().MaxQueries}

	var latestPtr *protocol.LatestPointer
	var usedTCP bool
	allAD := true

	if strings.TrimSpace(postID) == "" {
		latestRes, err := r.getLatest(ctx, budget, norm)
		if err != nil {
			return PostResult{}, err
		}
		postID = latestRes.Latest.ID
		latestPtr = &latestRes.Latest
		usedTCP = usedTCP || latestRes.UsedTCP
		allAD = allAD && latestRes.AuthenticatedData
	} else {
		postID = strings.ToLower(strings.TrimSpace(postID))
		if err := protocol.ValidatePostID(postID); err != nil {
			return PostResult{}, err
		}
	}

	var blogMeta *protocol.BlogMeta
	keys := make(map[string]ed25519.PublicKey)
	var warnings []string

	if metaRes, err := r.getBlogMeta(ctx, budget, norm); err == nil {
		blogMeta = &metaRes.Meta
		usedTCP = usedTCP || metaRes.UsedTCP
		allAD = allAD && metaRes.AuthenticatedData
		if extracted, kerr := protocol.ExtractBlogKeys(metaRes.Meta); kerr == nil {
			keys = extracted
		} else {
			warnings = append(warnings, fmt.Sprintf("could not parse public key from _blog.%s: %v", norm, kerr))
		}
	} else {
		warnings = append(warnings, fmt.Sprintf("could not fetch _blog.%s metadata: %v", norm, err))
	}

	post, err := r.readPostWithKeys(ctx, budget, norm, postID, blogMeta, keys)
	if err != nil {
		return PostResult{}, err
	}
	if latestPtr != nil && !strings.EqualFold(latestPtr.SHA256, post.Manifest.SHA256) {
		post.Warnings = append(post.Warnings, fmt.Sprintf("_latest pointer sha256 (%s) disagrees with post manifest sha256 (%s): possible stale manifest or cache", latestPtr.SHA256[:12], post.Manifest.SHA256[:12]))
	}
	post.Warnings = append(warnings, post.Warnings...)
	post.UsedTCP = post.UsedTCP || usedTCP
	post.AuthenticatedData = post.AuthenticatedData && allAD
	post.QueriesUsed = int(budget.used.Load())
	return post, nil
}

func (r *Reader) readPostWithKeys(ctx context.Context, budget *queryBudget, domain, postID string, blogMeta *protocol.BlogMeta, keys map[string]ed25519.PublicKey) (PostResult, error) {
	limits := r.limits()
	manifestName := protocol.PostManifestRecordName(domain, postID)
	mRes, err := r.lookupWithBudget(ctx, budget, manifestName)
	if err != nil {
		return PostResult{}, fmt.Errorf("fetch post manifest %s: %w", manifestName, err)
	}
	var manifest protocol.PostManifest
	var found bool
	var lastErr error
	for _, rec := range mRes.Records {
		m, err := protocol.ParsePostManifest(rec.Value, postID)
		if err == nil {
			manifest = m
			found = true
			break
		}
		lastErr = err
	}
	if !found {
		return PostResult{}, fmt.Errorf("no valid dnsblog/1 manifest at %s: %w", manifestName, lastErr)
	}
	if manifest.Size > limits.MaxPostSize {
		return PostResult{}, fmt.Errorf("post %s declared size %d exceeds limit %d bytes", postID, manifest.Size, limits.MaxPostSize)
	}
	if manifest.Chunks > limits.MaxChunks {
		return PostResult{}, fmt.Errorf("post %s declared %d chunks, exceeding limit %d", postID, manifest.Chunks, limits.MaxChunks)
	}

	allAD := mRes.AuthenticatedData
	usedTCP := mRes.UsedTCP

	chunkRRSets := make([][]string, manifest.Chunks)
	for i := 0; i < manifest.Chunks; i++ {
		cName := protocol.PostChunkRecordName(domain, postID, i)
		cRes, err := r.lookupWithBudget(ctx, budget, cName)
		if err != nil {
			return PostResult{}, fmt.Errorf("fetch chunk %s: %w", cName, err)
		}
		if !cRes.AuthenticatedData {
			allAD = false
		}
		if cRes.UsedTCP {
			usedTCP = true
		}
		vals := make([]string, len(cRes.Records))
		for j, rec := range cRes.Records {
			vals[j] = rec.Value
		}
		chunkRRSets[i] = vals
	}

	bodyBytes, err := protocol.ReassembleChunks(manifest, chunkRRSets, limits)
	if err != nil {
		return PostResult{}, fmt.Errorf("reconstruct post %s: %w", postID, err)
	}

	sigVer := protocol.VerifyManifestSignature(domain, manifest, keys)
	var warnings []string
	if sigVer.State == protocol.SigInvalid {
		warnings = append(warnings, sigVer.Detail)
	} else if sigVer.State == protocol.SigUnknownKey {
		warnings = append(warnings, sigVer.Detail)
	}

	return PostResult{
		Domain:            domain,
		Blog:              blogMeta,
		Manifest:          manifest,
		Body:              string(bodyBytes),
		SHA256Verified:    true,
		Signature:         sigVer,
		AuthenticatedData: allAD,
		UsedTCP:           usedTCP,
		QueriesUsed:       int(budget.used.Load()),
		Warnings:          warnings,
	}, nil
}

type PostCheck struct {
	ID             string                         `json:"id"`
	Title          string                         `json:"title,omitempty"`
	OK             bool                           `json:"ok"`
	Chunks         int                            `json:"chunks"`
	Size           int                            `json:"size"`
	SHA256Verified bool                           `json:"sha256_verified"`
	Signature      protocol.SignatureVerification `json:"signature"`
	Error          string                         `json:"error,omitempty"`
}

type VerificationReport struct {
	Domain            string             `json:"domain"`
	OK                bool               `json:"ok"`
	BlogMeta          *protocol.BlogMeta `json:"blog_meta,omitempty"`
	LatestID          string             `json:"latest_id,omitempty"`
	ArchiveTotal      int                `json:"archive_total"`
	Posts             []PostCheck        `json:"posts"`
	AuthenticatedData bool               `json:"dnssec_ad"`
	Errors            []string           `json:"errors,omitempty"`
	Warnings          []string           `json:"warnings,omitempty"`
	QueriesUsed       int                `json:"queries_used"`
}

func (r *Reader) VerifyBlog(ctx context.Context, domain string) VerificationReport {
	report := VerificationReport{
		Domain:            domain,
		OK:                true,
		AuthenticatedData: true,
	}
	norm, err := protocol.NormalizeDomain(domain)
	if err != nil {
		report.OK = false
		report.Errors = append(report.Errors, err.Error())
		return report
	}
	report.Domain = norm

	ctx, cancel := r.withOpTimeout(ctx)
	defer cancel()
	budget := &queryBudget{limit: r.limits().MaxQueries}

	keys := make(map[string]ed25519.PublicKey)
	metaRes, err := r.getBlogMeta(ctx, budget, norm)
	if err != nil {
		report.OK = false
		report.Errors = append(report.Errors, fmt.Sprintf("_blog.%s: %v", norm, err))
	} else {
		report.BlogMeta = &metaRes.Meta
		report.AuthenticatedData = report.AuthenticatedData && metaRes.AuthenticatedData
		if k, kerr := protocol.ExtractBlogKeys(metaRes.Meta); kerr != nil {
			report.OK = false
			report.Errors = append(report.Errors, fmt.Sprintf("public key error: %v", kerr))
		} else {
			keys = k
		}
	}

	var latestPtr *protocol.LatestPointer
	latestRes, err := r.getLatest(ctx, budget, norm)
	if err != nil {
		report.OK = false
		report.Errors = append(report.Errors, fmt.Sprintf("_latest._blog.%s: %v", norm, err))
	} else {
		latestPtr = &latestRes.Latest
		report.LatestID = latestRes.Latest.ID
		report.AuthenticatedData = report.AuthenticatedData && latestRes.AuthenticatedData
	}

	checkedIDs := make(map[string]bool)
	var postIDs []string

	archRes, err := r.getArchive(ctx, budget, norm)
	if err != nil {
		report.OK = false
		report.Errors = append(report.Errors, fmt.Sprintf("_index._blog.%s: %v", norm, err))
	} else {
		report.ArchiveTotal = len(archRes.Entries)
		report.AuthenticatedData = report.AuthenticatedData && archRes.AuthenticatedData
		report.Warnings = append(report.Warnings, archRes.Warnings...)
		for _, e := range archRes.Entries {
			if !checkedIDs[e.ID] {
				checkedIDs[e.ID] = true
				postIDs = append(postIDs, e.ID)
			}
		}
		if latestPtr != nil && len(archRes.Entries) > 0 && archRes.Entries[0].ID != latestPtr.ID {
			report.Warnings = append(report.Warnings, fmt.Sprintf("_latest points to %s while _index newest entry is %s (possible stale cache or propagation lag)", latestPtr.ID, archRes.Entries[0].ID))
		}
	}

	if latestPtr != nil && !checkedIDs[latestPtr.ID] {
		postIDs = append([]string{latestPtr.ID}, postIDs...)
		if report.ArchiveTotal > 0 {
			report.Warnings = append(report.Warnings, fmt.Sprintf("_latest post %s is not present in _index archive", latestPtr.ID))
		}
	}

	for _, id := range postIDs {
		post, err := r.readPostWithKeys(ctx, budget, norm, id, report.BlogMeta, keys)
		if err != nil {
			report.OK = false
			report.Posts = append(report.Posts, PostCheck{
				ID:    id,
				OK:    false,
				Error: err.Error(),
			})
			report.Errors = append(report.Errors, fmt.Sprintf("post %s: %v", id, err))
			continue
		}
		report.AuthenticatedData = report.AuthenticatedData && post.AuthenticatedData
		pc := PostCheck{
			ID:             id,
			Title:          post.Manifest.Title,
			OK:             true,
			Chunks:         post.Manifest.Chunks,
			Size:           post.Manifest.Size,
			SHA256Verified: post.SHA256Verified,
			Signature:      post.Signature,
		}
		if post.Signature.State == protocol.SigInvalid {
			pc.OK = false
			pc.Error = post.Signature.Detail
			report.OK = false
			report.Errors = append(report.Errors, fmt.Sprintf("post %s: %s", id, post.Signature.Detail))
		} else if post.Signature.State == protocol.SigUnknownKey {
			report.Warnings = append(report.Warnings, fmt.Sprintf("post %s: %s", id, post.Signature.Detail))
		}
		if latestPtr != nil && id == latestPtr.ID && !strings.EqualFold(latestPtr.SHA256, post.Manifest.SHA256) {
			pc.OK = false
			pc.Error = "manifest sha256 does not match _latest pointer sha256"
			report.OK = false
			report.Errors = append(report.Errors, fmt.Sprintf("post %s: %s", id, pc.Error))
		}
		report.Posts = append(report.Posts, pc)
	}

	report.QueriesUsed = int(budget.used.Load())
	return report
}
