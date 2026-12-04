package blog

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/drawmeanelephant/dnsblog/internal/protocol"
	"github.com/drawmeanelephant/dnsblog/internal/provider"
)

type PublishOptions struct {
	Domain          string
	BlogMeta        protocol.BlogMeta
	ChunkOptions    protocol.ChunkOptions
	SigningKey      *protocol.KeyPair
	TTLImmutable    uint32
	TTLMutable      uint32
	ArchivePageSize int
	PruneStalePages bool
}

type BuiltPostRecords struct {
	Domain   string
	PostID   string
	Manifest protocol.PostManifest
	Encoded  protocol.EncodedPost
	Records  []provider.Record
}

func BuildPostRecords(doc protocol.PostDocument, opts PublishOptions) (BuiltPostRecords, error) {
	domain, err := protocol.NormalizeDomain(opts.Domain)
	if err != nil {
		return BuiltPostRecords{}, err
	}
	encoded, err := protocol.EncodePostContent([]byte(doc.Body), opts.ChunkOptions)
	if err != nil {
		return BuiltPostRecords{}, err
	}
	postID := doc.ID
	if postID == "" {
		postID = protocol.GeneratePostID(doc.Title, doc.Date, encoded.SHA256)
	}
	if err := protocol.ValidatePostID(postID); err != nil {
		return BuiltPostRecords{}, err
	}

	author := doc.Author
	if author == "" {
		author = opts.BlogMeta.Author
	}
	manifest := protocol.PostManifest{
		Version:        protocol.ProtocolVersion,
		ID:             postID,
		Title:          doc.Title,
		Timestamp:      doc.Date.UTC(),
		Author:         author,
		Summary:        doc.Summary,
		Tags:           doc.Tags,
		ContentType:    doc.ContentType,
		Encoding:       encoded.Encoding,
		Chunks:         len(encoded.Chunks),
		Size:           encoded.Size,
		CompressedSize: encoded.CompressedSize,
		SHA256:         encoded.SHA256,
		Replaces:       doc.Replaces,
	}
	if opts.SigningKey != nil {
		if err := protocol.SignManifest(domain, &manifest, *opts.SigningKey); err != nil {
			return BuiltPostRecords{}, fmt.Errorf("sign manifest: %w", err)
		}
	}

	ttlImm := opts.TTLImmutable
	if ttlImm == 0 {
		ttlImm = protocol.DefaultTTLImmutable
	}

	var recs []provider.Record
	for _, ch := range encoded.Chunks {
		name := protocol.PostChunkRecordName(domain, postID, ch.Index)
		for _, part := range ch.Parts {
			recs = append(recs, provider.Record{
				Name:  name,
				Type:  "TXT",
				TTL:   ttlImm,
				Value: part.Encode(),
			})
		}
	}
	recs = append(recs, provider.Record{
		Name:  protocol.PostManifestRecordName(domain, postID),
		Type:  "TXT",
		TTL:   ttlImm,
		Value: manifest.Encode(),
	})

	return BuiltPostRecords{
		Domain:   domain,
		PostID:   postID,
		Manifest: manifest,
		Encoded:  encoded,
		Records:  recs,
	}, nil
}

type Publisher struct {
	Provider provider.Provider
}

func NewPublisher(p provider.Provider) *Publisher {
	return &Publisher{Provider: p}
}

func (p *Publisher) PlanPublish(ctx context.Context, doc protocol.PostDocument, opts PublishOptions) (provider.PublishPlan, BuiltPostRecords, error) {
	built, err := BuildPostRecords(doc, opts)
	if err != nil {
		return provider.PublishPlan{}, BuiltPostRecords{}, err
	}
	domain := built.Domain

	existing, quotaInfo, err := p.Provider.ListManagedTXT(ctx, domain)
	if err != nil {
		return provider.PublishPlan{}, BuiltPostRecords{}, fmt.Errorf("discover existing managed DNS records: %w", err)
	}

	byName := make(map[string][]provider.Record)
	for _, rec := range existing {
		key := strings.ToLower(strings.TrimSuffix(rec.Name, "."))
		byName[key] = append(byName[key], rec)
	}

	var currentSeq uint64
	if latestRecs := byName[protocol.LatestRecordName(domain)]; len(latestRecs) > 0 {
		if lp, err := protocol.ParseLatestPointer(latestRecs[0].Value); err == nil && lp.Seq > currentSeq {
			currentSeq = lp.Seq
		}
	}
	var existingEntries []protocol.ArchiveEntry
	if idxRecs := byName[protocol.IndexRecordName(domain)]; len(idxRecs) > 0 {
		if idx, err := protocol.ParseArchiveIndex(idxRecs[0].Value); err == nil {
			if idx.Seq > currentSeq {
				currentSeq = idx.Seq
			}
			for pg := 0; pg < idx.Pages; pg++ {
				pName := protocol.IndexPageRecordName(domain, pg)
				txts := make([]string, len(byName[pName]))
				for i, r := range byName[pName] {
					txts[i] = r.Value
				}
				if parsedPage, err := protocol.ParseArchivePageRRSet(txts, pg); err == nil {
					existingEntries = append(existingEntries, parsedPage.Entries...)
				}
			}
		}
	}

	nextSeq := currentSeq + 1
	newEntry := protocol.ArchiveEntry{
		ID:        built.PostID,
		Timestamp: built.Manifest.Timestamp,
		Title:     built.Manifest.Title,
	}

	merged := make([]protocol.ArchiveEntry, 0, len(existingEntries)+1)
	merged = append(merged, newEntry)
	for _, e := range existingEntries {
		if e.ID == built.PostID {
			continue
		}
		merged = append(merged, e)
	}
	sort.SliceStable(merged, func(i, j int) bool {
		if !merged[i].Timestamp.Equal(merged[j].Timestamp) {
			return merged[i].Timestamp.After(merged[j].Timestamp)
		}
		return merged[i].ID == built.PostID
	})

	ttlImm := opts.TTLImmutable
	if ttlImm == 0 {
		ttlImm = protocol.DefaultTTLImmutable
	}
	ttlMut := opts.TTLMutable
	if ttlMut == 0 {
		ttlMut = protocol.DefaultTTLMutable
	}
	pageSize := opts.ArchivePageSize
	if pageSize <= 0 {
		pageSize = protocol.DefaultArchivePageSize
	}

	var changes []provider.Change

	// Phase 1: Chunk records (immutable)
	for _, ch := range built.Encoded.Chunks {
		cName := protocol.PostChunkRecordName(domain, built.PostID, ch.Index)
		desired := make([]provider.Record, len(ch.Parts))
		for i, part := range ch.Parts {
			desired[i] = provider.Record{
				Name:  cName,
				Type:  "TXT",
				TTL:   ttlImm,
				Value: part.Encode(),
			}
		}
		changes = append(changes, diffRRSet(provider.PhaseChunks, byName[cName], desired)...)
	}

	// Phase 2: Post manifest (immutable)
	mName := protocol.PostManifestRecordName(domain, built.PostID)
	changes = append(changes, diffSingleRecord(provider.PhaseManifest, byName[mName], provider.Record{
		Name:  mName,
		Type:  "TXT",
		TTL:   ttlImm,
		Value: built.Manifest.Encode(),
	})...)

	// Phase 3: Blog metadata (_blog.<domain>)
	meta := opts.BlogMeta
	if meta.Version == "" {
		meta.Version = protocol.ProtocolVersion
	}
	if meta.Title == "" {
		meta.Title = domain
	}
	if opts.SigningKey != nil && meta.PublicKey == "" {
		meta.PublicKey = protocol.FormatPublicKeyField(opts.SigningKey.KeyID, opts.SigningKey.PublicKey)
	}
	bName := protocol.BlogRecordName(domain)
	changes = append(changes, diffSingleRecord(provider.PhaseBlogMeta, byName[bName], provider.Record{
		Name:  bName,
		Type:  "TXT",
		TTL:   ttlMut,
		Value: meta.Encode(),
	})...)

	// Phase 4: Archive pages (_p0, _p1, ...)
	pages := paginateArchiveEntries(merged, pageSize, nextSeq)
	for _, pg := range pages {
		pName := protocol.IndexPageRecordName(domain, pg.Page)
		changes = append(changes, diffSingleRecord(provider.PhaseIndexPages, byName[pName], provider.Record{
			Name:  pName,
			Type:  "TXT",
			TTL:   ttlMut,
			Value: pg.Encode(),
		})...)
	}

	// Phase 5: Archive root (_index.<domain>)
	idx := protocol.ArchiveIndex{
		Version: protocol.ProtocolVersion,
		Pages:   len(pages),
		Total:   len(merged),
		Seq:     nextSeq,
		Updated: time.Now().UTC().Truncate(time.Second),
	}
	idxName := protocol.IndexRecordName(domain)
	changes = append(changes, diffSingleRecord(provider.PhaseIndexRoot, byName[idxName], provider.Record{
		Name:  idxName,
		Type:  "TXT",
		TTL:   ttlMut,
		Value: idx.Encode(),
	})...)

	// Phase 6: Latest pointer (_latest._blog.<domain>) — ALWAYS LAST!
	latest := protocol.LatestPointer{
		Version:   protocol.ProtocolVersion,
		ID:        built.PostID,
		Timestamp: built.Manifest.Timestamp,
		Title:     built.Manifest.Title,
		SHA256:    built.Manifest.SHA256,
		Seq:       nextSeq,
	}
	latestName := protocol.LatestRecordName(domain)
	changes = append(changes, diffSingleRecord(provider.PhaseLatest, byName[latestName], provider.Record{
		Name:  latestName,
		Type:  "TXT",
		TTL:   ttlMut,
		Value: latest.Encode(),
	})...)

	// Phase 7: Optional cleanup of stale archive pages
	if opts.PruneStalePages {
		for name, recs := range byName {
			if strings.HasPrefix(name, "_p") && strings.HasSuffix(name, "._index._blog."+domain) {
				isActive := false
				for _, pg := range pages {
					if name == protocol.IndexPageRecordName(domain, pg.Page) {
						isActive = true
						break
					}
				}
				if !isActive {
					for _, rec := range recs {
						recCopy := rec
						changes = append(changes, provider.Change{
							Action:   provider.ActionDelete,
							Phase:    provider.PhaseCleanup,
							Record:   recCopy,
							Existing: &recCopy,
						})
					}
				}
			}
		}
	}

	sort.SliceStable(changes, func(i, j int) bool {
		return changes[i].Phase < changes[j].Phase
	})

	est := provider.QuotaEstimate{
		Provider:      quotaInfo.ProviderName,
		CurrentTotal:  quotaInfo.CurrentZoneTotal,
		ManagedBefore: quotaInfo.ManagedCount,
		MaxRecords:    quotaInfo.MaxRecords,
	}
	destructive := 0
	for _, ch := range changes {
		switch ch.Action {
		case provider.ActionCreate:
			est.Creates++
		case provider.ActionUpdate:
			est.Updates++
		case provider.ActionDelete:
			est.Deletes++
			destructive++
		}
	}
	est.ProjectedTotal = est.CurrentTotal + est.Creates - est.Deletes
	if est.MaxRecords > 0 && est.ProjectedTotal > est.MaxRecords {
		est.ExceedsQuota = true
	}

	plan := provider.PublishPlan{
		Domain:           domain,
		PostID:           built.PostID,
		Changes:          changes,
		Quota:            est,
		DestructiveCount: destructive,
	}
	return plan, built, nil
}

func (p *Publisher) ApplyPlan(ctx context.Context, plan provider.PublishPlan) error {
	if plan.Quota.ExceedsQuota {
		return fmt.Errorf("%w: plan projects %d records (max %d)", provider.ErrQuotaExceeded, plan.Quota.ProjectedTotal, plan.Quota.MaxRecords)
	}
	for i, ch := range plan.Changes {
		switch ch.Action {
		case provider.ActionCreate:
			if _, err := p.Provider.CreateTXT(ctx, plan.Domain, ch.Record); err != nil {
				return fmt.Errorf("step %d/%d (%s create %s): %w", i+1, len(plan.Changes), ch.Phase, ch.Record.Name, err)
			}
		case provider.ActionUpdate:
			if _, err := p.Provider.UpdateTXT(ctx, plan.Domain, ch.Record); err != nil {
				return fmt.Errorf("step %d/%d (%s update %s): %w", i+1, len(plan.Changes), ch.Phase, ch.Record.Name, err)
			}
		case provider.ActionDelete:
			if err := p.Provider.DeleteTXT(ctx, plan.Domain, ch.Record); err != nil {
				return fmt.Errorf("step %d/%d (%s delete %s): %w", i+1, len(plan.Changes), ch.Phase, ch.Record.Name, err)
			}
		}
	}
	return nil
}

func diffSingleRecord(phase provider.PublishPhase, existing []provider.Record, desired provider.Record) []provider.Change {
	if len(existing) == 0 {
		return []provider.Change{{
			Action: provider.ActionCreate,
			Phase:  phase,
			Record: desired,
		}}
	}
	var changes []provider.Change
	primary := existing[0]
	if primary.Value != desired.Value || (desired.TTL > 0 && primary.TTL != desired.TTL) {
		updated := desired
		updated.ID = primary.ID
		exCopy := primary
		changes = append(changes, provider.Change{
			Action:   provider.ActionUpdate,
			Phase:    phase,
			Record:   updated,
			Existing: &exCopy,
		})
	}
	// Remove unexpected duplicate records at a single-record owner name
	for _, dup := range existing[1:] {
		dupCopy := dup
		changes = append(changes, provider.Change{
			Action:   provider.ActionDelete,
			Phase:    provider.PhaseCleanup,
			Record:   dupCopy,
			Existing: &dupCopy,
		})
	}
	return changes
}

func diffRRSet(phase provider.PublishPhase, existing []provider.Record, desired []provider.Record) []provider.Change {
	matchedExisting := make(map[int]bool)
	matchedDesired := make(map[int]bool)

	for di, d := range desired {
		for ei, e := range existing {
			if matchedExisting[ei] {
				continue
			}
			if e.Value == d.Value && (d.TTL == 0 || e.TTL == d.TTL) {
				matchedExisting[ei] = true
				matchedDesired[di] = true
				break
			}
		}
	}

	var changes []provider.Change
	var unmatchedExisting []int
	for ei := range existing {
		if !matchedExisting[ei] {
			unmatchedExisting = append(unmatchedExisting, ei)
		}
	}
	var unmatchedDesired []int
	for di := range desired {
		if !matchedDesired[di] {
			unmatchedDesired = append(unmatchedDesired, di)
		}
	}

	pairCount := len(unmatchedExisting)
	if len(unmatchedDesired) < pairCount {
		pairCount = len(unmatchedDesired)
	}
	for k := 0; k < pairCount; k++ {
		ex := existing[unmatchedExisting[k]]
		des := desired[unmatchedDesired[k]]
		des.ID = ex.ID
		exCopy := ex
		changes = append(changes, provider.Change{
			Action:   provider.ActionUpdate,
			Phase:    phase,
			Record:   des,
			Existing: &exCopy,
		})
	}
	for k := pairCount; k < len(unmatchedDesired); k++ {
		changes = append(changes, provider.Change{
			Action: provider.ActionCreate,
			Phase:  phase,
			Record: desired[unmatchedDesired[k]],
		})
	}
	for k := pairCount; k < len(unmatchedExisting); k++ {
		exCopy := existing[unmatchedExisting[k]]
		changes = append(changes, provider.Change{
			Action:   provider.ActionDelete,
			Phase:    provider.PhaseCleanup,
			Record:   exCopy,
			Existing: &exCopy,
		})
	}
	return changes
}

func paginateArchiveEntries(entries []protocol.ArchiveEntry, maxEntriesPerPage int, seq uint64) []protocol.ArchivePage {
	const maxPageBytes = 900
	if len(entries) == 0 {
		return nil
	}
	var pages []protocol.ArchivePage
	var cur []protocol.ArchiveEntry

	flush := func() {
		if len(cur) == 0 {
			return
		}
		pages = append(pages, protocol.ArchivePage{
			Version: protocol.ProtocolVersion,
			Page:    len(pages),
			Seq:     seq,
			Entries: cur,
		})
		cur = nil
	}

	for _, e := range entries {
		candidate := append(append([]protocol.ArchiveEntry(nil), cur...), e)
		probe := protocol.ArchivePage{
			Version: protocol.ProtocolVersion,
			Page:    len(pages),
			Seq:     seq,
			Entries: candidate,
		}
		if len(cur) > 0 && (len(candidate) > maxEntriesPerPage || len(probe.Encode()) > maxPageBytes) {
			flush()
		}
		cur = append(cur, e)
	}
	flush()
	return pages
}
