package blog

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drawmeanelephant/dnsblog/internal/dnsclient"
	"github.com/drawmeanelephant/dnsblog/internal/protocol"
	"github.com/drawmeanelephant/dnsblog/internal/provider"
)

func TestEndToEndPublishAndReadAgainstLocalDNSServer(t *testing.T) {
	srv, err := dnsclient.NewTestServer()
	if err != nil {
		t.Fatalf("NewTestServer: %v", err)
	}
	defer srv.Close()

	mock := provider.NewMockProvider(srv)
	mock.SeedUnmanagedRecord(provider.Record{Name: "example.org", Type: "TXT", TTL: 300, Value: "v=spf1 -all"})
	mock.SeedUnmanagedRecord(provider.Record{Name: "_dmarc.example.org", Type: "TXT", TTL: 300, Value: "v=DMARC1; p=reject"})

	kp, err := protocol.GenerateKeyPair("")
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	pub := NewPublisher(mock)
	opts := PublishOptions{
		Domain: "example.org",
		BlogMeta: protocol.BlogMeta{
			Title:       "DNS Dispatch 📡",
			Description: "The web is optional.",
			Author:      "Ada",
			Lang:        "en",
		},
		SigningKey: &kp,
	}

	ctx := context.Background()
	doc1 := protocol.PostDocument{
		Title:       "First Post — Hello DNS 🌍",
		Date:        time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
		Summary:     "Publishing plain text through DNS TXT records.",
		Tags:        []string{"dns", "minimalism"},
		ContentType: protocol.ContentTypeMarkdown,
		Body:        "# First Post — Hello DNS 🌍\n\nCafé ☕, 東京, and pure DNS packets!\n\n" + strings.Repeat("The web is optional. ", 40) + "\n",
	}

	plan1, built1, err := pub.PlanPublish(ctx, doc1, opts)
	if err != nil {
		t.Fatalf("PlanPublish 1: %v", err)
	}
	if err := pub.ApplyPlan(ctx, plan1); err != nil {
		t.Fatalf("ApplyPlan 1: %v", err)
	}

	// Verify strict publishing order: chunks and manifest precede _index and _latest
	ops := mock.OpLog()
	idxManifest, idxLatest := -1, -1
	for i, op := range ops {
		if op.Name == protocol.PostManifestRecordName("example.org", built1.PostID) {
			idxManifest = i
		}
		if op.Name == protocol.LatestRecordName("example.org") {
			idxLatest = i
		}
	}
	if idxManifest < 0 || idxLatest < 0 || idxManifest >= idxLatest {
		t.Fatalf("unsafe publish ordering: manifest=%d latest=%d ops=%+v", idxManifest, idxLatest, ops)
	}

	// Publish a second post
	doc2 := protocol.PostDocument{
		Title:       "Second Post: Pagination & Signatures",
		Date:        time.Date(2026, 12, 3, 18, 0, 0, 0, time.UTC),
		ContentType: protocol.ContentTypeMarkdown,
		Body:        "# Second Post\n\nVerifying archive order and Ed25519 signatures.\n",
	}
	plan2, built2, err := pub.PlanPublish(ctx, doc2, opts)
	if err != nil {
		t.Fatalf("PlanPublish 2: %v", err)
	}
	if err := pub.ApplyPlan(ctx, plan2); err != nil {
		t.Fatalf("ApplyPlan 2: %v", err)
	}

	// Read back via native DNS client over localhost UDP
	client := dnsclient.NewClient(srv.Addr())
	reader := NewReader(client)

	latestPost, err := reader.ReadPost(ctx, "example.org", "")
	if err != nil {
		t.Fatalf("ReadPost latest: %v", err)
	}
	if latestPost.Manifest.ID != built2.PostID {
		t.Fatalf("expected latest post %s, got %s", built2.PostID, latestPost.Manifest.ID)
	}
	if latestPost.Body != doc2.Body {
		t.Fatalf("latest body mismatch:\ngot:  %q\nwant: %q", latestPost.Body, doc2.Body)
	}
	if !latestPost.SHA256Verified || latestPost.Signature.State != protocol.SigValid {
		t.Fatalf("expected valid SHA256 and Ed25519 signature, got sha=%v sig=%+v", latestPost.SHA256Verified, latestPost.Signature)
	}

	firstPost, err := reader.ReadPost(ctx, "example.org", built1.PostID)
	if err != nil {
		t.Fatalf("ReadPost first: %v", err)
	}
	if firstPost.Body != doc1.Body {
		t.Fatalf("first post Unicode/emoji body mismatch")
	}

	arch, err := reader.GetArchive(ctx, "example.org")
	if err != nil {
		t.Fatalf("GetArchive: %v", err)
	}
	if len(arch.Entries) != 2 || arch.Entries[0].ID != built2.PostID || arch.Entries[1].ID != built1.PostID {
		t.Fatalf("unexpected archive order: %+v", arch.Entries)
	}

	report := reader.VerifyBlog(ctx, "example.org")
	if !report.OK || len(report.Posts) != 2 {
		t.Fatalf("VerifyBlog failed: %+v", report)
	}

	// Confirm unrelated DNS records remain completely untouched
	allRecs := mock.AllRecords()
	foundSPF, foundDMARC := false, false
	for _, r := range allRecs {
		if r.Name == "example.org" && r.Value == "v=spf1 -all" {
			foundSPF = true
		}
		if r.Name == "_dmarc.example.org" && r.Value == "v=DMARC1; p=reject" {
			foundDMARC = true
		}
	}
	if !foundSPF || !foundDMARC {
		t.Fatalf("unmanaged records were altered: spf=%v dmarc=%v", foundSPF, foundDMARC)
	}
}

func TestInterruptedPublishingAndIdempotentResume(t *testing.T) {
	srv, err := dnsclient.NewTestServer()
	if err != nil {
		t.Fatalf("NewTestServer: %v", err)
	}
	defer srv.Close()

	mock := provider.NewMockProvider(srv)
	pub := NewPublisher(mock)
	reader := NewReader(dnsclient.NewClient(srv.Addr()))
	ctx := context.Background()

	opts := PublishOptions{
		Domain:   "example.org",
		BlogMeta: protocol.BlogMeta{Title: "Resilient Blog"},
	}

	doc1 := protocol.PostDocument{
		Title:       "Baseline Post",
		Date:        time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		ContentType: protocol.ContentTypePlain,
		Body:        "Initial consistent content.\n",
	}
	p1, b1, err := pub.PlanPublish(ctx, doc1, opts)
	if err != nil {
		t.Fatalf("PlanPublish 1: %v", err)
	}
	if err := pub.ApplyPlan(ctx, p1); err != nil {
		t.Fatalf("ApplyPlan 1: %v", err)
	}

	// Publish a large second post, injecting a failure after 2 writes (mid-chunk!)
	var largeBody strings.Builder
	for i := 0; i < 400; i++ {
		fmt.Fprintf(&largeBody, "Paragraph %d: unique-entropy-%x-%d\n", i, i*2654435761, i*i)
	}
	doc2 := protocol.PostDocument{
		Title:       "Interrupted Post",
		Date:        time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC),
		ContentType: protocol.ContentTypeMarkdown,
		Body:        largeBody.String(),
	}

	mock.ResetFault()
	mock.FailAfterOps = 2
	p2, b2, err := pub.PlanPublish(ctx, doc2, opts)
	if err != nil {
		t.Fatalf("PlanPublish 2: %v", err)
	}
	if err := pub.ApplyPlan(ctx, p2); !errors.Is(err, provider.ErrInjectedFault) {
		t.Fatalf("expected injected fault during publish, got %v", err)
	}

	// While interrupted, readers MUST still cleanly read doc1 from _latest!
	liveLatest, err := reader.ReadPost(ctx, "example.org", "")
	if err != nil {
		t.Fatalf("ReadPost during interrupted publish failed: %v", err)
	}
	if liveLatest.Manifest.ID != b1.PostID || liveLatest.Body != doc1.Body {
		t.Fatalf("interrupted publish corrupted live latest post: got %s", liveLatest.Manifest.ID)
	}

	// Clear fault and re-run publish: should resume idempotently, skipping already-created chunks!
	mock.ResetFault()
	p2Retry, _, err := pub.PlanPublish(ctx, doc2, opts)
	if err != nil {
		t.Fatalf("PlanPublish 2 retry: %v", err)
	}
	if len(p2Retry.Changes) >= len(p2.Changes) {
		t.Fatalf("expected retry plan to skip already-published chunks (%d vs %d)", len(p2Retry.Changes), len(p2.Changes))
	}
	if err := pub.ApplyPlan(ctx, p2Retry); err != nil {
		t.Fatalf("ApplyPlan 2 retry: %v", err)
	}

	finalLatest, err := reader.ReadPost(ctx, "example.org", "")
	if err != nil {
		t.Fatalf("ReadPost after resume: %v", err)
	}
	if finalLatest.Manifest.ID != b2.PostID || finalLatest.Body != doc2.Body {
		t.Fatalf("resumed post body mismatch")
	}
}

func TestLargePostStrict255UnorderedAndTCPFallback(t *testing.T) {
	srv, err := dnsclient.NewTestServer()
	if err != nil {
		t.Fatalf("NewTestServer: %v", err)
	}
	defer srv.Close()

	srv.SetShuffleRRSets(true)
	srv.SetMaxUDPPayload(512) // Force TCP fallback on larger multi-part chunks!

	mock := provider.NewMockProvider(srv)
	pub := NewPublisher(mock)
	client := dnsclient.NewClient(srv.Addr())
	reader := NewReader(client)
	ctx := context.Background()

	var body strings.Builder
	body.WriteString("# Large Post Over DNS\n\n")
	for i := 0; i < 300; i++ {
		fmt.Fprintf(&body, "Line %04d: Testing 255-byte TXT chunking, shuffling, and TCP fallback 🚀 token=%x\n", i, i*7919)
	}

	doc := protocol.PostDocument{
		Title:       "Large Shuffled TCP Post",
		Date:        time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC),
		ContentType: protocol.ContentTypeMarkdown,
		Body:        body.String(),
	}
	opts := PublishOptions{
		Domain:   "example.org",
		BlogMeta: protocol.BlogMeta{Title: "Large Post Blog"},
		ChunkOptions: protocol.ChunkOptions{
			MaxChunkDataSize: 700,
			MaxTXTBytes:      255,
			Compression:      protocol.CompressAuto,
		},
	}

	plan, _, err := pub.PlanPublish(ctx, doc, opts)
	if err != nil {
		t.Fatalf("PlanPublish: %v", err)
	}
	if err := pub.ApplyPlan(ctx, plan); err != nil {
		t.Fatalf("ApplyPlan: %v", err)
	}

	res, err := reader.ReadPost(ctx, "example.org", "")
	if err != nil {
		t.Fatalf("ReadPost: %v", err)
	}
	if !res.UsedTCP {
		t.Fatal("expected TCP fallback to be exercised")
	}
	if res.Body != doc.Body {
		t.Fatalf("large post body mismatch (got %d bytes, want %d)", len(res.Body), len(doc.Body))
	}
}

func TestFaultDetectionQuotaMissingChunkStaleManifestInvalidSig(t *testing.T) {
	srv, err := dnsclient.NewTestServer()
	if err != nil {
		t.Fatalf("NewTestServer: %v", err)
	}
	defer srv.Close()

	mock := provider.NewMockProvider(srv)
	pub := NewPublisher(mock)
	reader := NewReader(dnsclient.NewClient(srv.Addr()))
	ctx := context.Background()

	// 1. Quota exhaustion
	mock.MaxRecords = 3
	doc := protocol.PostDocument{
		Title:       "Quota Test",
		Date:        time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC),
		ContentType: protocol.ContentTypePlain,
		Body:        "Small post needing >3 total DNS records.\n",
	}
	opts := PublishOptions{
		Domain:   "example.org",
		BlogMeta: protocol.BlogMeta{Title: "Quota Blog"},
	}
	plan, _, err := pub.PlanPublish(ctx, doc, opts)
	if err != nil {
		t.Fatalf("PlanPublish: %v", err)
	}
	if !plan.Quota.ExceedsQuota {
		t.Fatalf("expected plan.Quota.ExceedsQuota==true, got %+v", plan.Quota)
	}
	if err := pub.ApplyPlan(ctx, plan); !errors.Is(err, provider.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded, got %v", err)
	}

	// Lift quota and publish with signature
	mock.MaxRecords = 100
	kp, _ := protocol.GenerateKeyPair("k1")
	opts.SigningKey = &kp
	plan, built, err := pub.PlanPublish(ctx, doc, opts)
	if err != nil || pub.ApplyPlan(ctx, plan) != nil {
		t.Fatalf("publish failed after lifting quota: %v", err)
	}

	// 2. Missing chunk
	chunk0 := protocol.PostChunkRecordName("example.org", built.PostID, 0)
	srv.DeleteName(chunk0)
	if _, err := reader.ReadPost(ctx, "example.org", built.PostID); err == nil {
		t.Fatal("expected ReadPost to fail when c0 chunk is missing")
	}

	// Restore chunk0
	for _, r := range built.Records {
		if r.Name == chunk0 {
			srv.SetTXT(chunk0, r.TTL, r.Value)
		}
	}

	// 3. Stale _latest pointer (sha256 mismatch)
	staleLatest := protocol.LatestPointer{
		Version:   protocol.ProtocolVersion,
		ID:        built.PostID,
		Timestamp: built.Manifest.Timestamp,
		Title:     built.Manifest.Title,
		SHA256:    strings.Repeat("0", 64),
		Seq:       99,
	}
	srv.SetTXT(protocol.LatestRecordName("example.org"), 300, staleLatest.Encode())
	report := reader.VerifyBlog(ctx, "example.org")
	if report.OK {
		t.Fatalf("expected VerifyBlog to fail on stale _latest sha256 mismatch")
	}

	// 4. Invalid signature (rotate published key to unrelated key without keeping old key)
	otherKP, _ := protocol.GenerateKeyPair("k1") // same kid, wrong pubkey!
	badMeta := protocol.BlogMeta{
		Version:   protocol.ProtocolVersion,
		Title:     "Quota Blog",
		PublicKey: protocol.FormatPublicKeyField(otherKP.KeyID, otherKP.PublicKey),
	}
	srv.SetTXT(protocol.BlogRecordName("example.org"), 300, badMeta.Encode())
	postRes, err := reader.ReadPost(ctx, "example.org", built.PostID)
	if err != nil {
		t.Fatalf("ReadPost should still return reconstructed post with invalid signature status: %v", err)
	}
	if postRes.Signature.State != protocol.SigInvalid {
		t.Fatalf("expected SigInvalid for mismatched pubkey, got %+v", postRes.Signature)
	}
	verReport := reader.VerifyBlog(ctx, "example.org")
	if verReport.OK {
		t.Fatal("VerifyBlog must report OK=false on invalid signature")
	}
}

func TestZonefilePublishAndReadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	zonePath := filepath.Join(dir, "example.org.zone")

	zp := provider.NewZonefileProvider(zonePath)
	pub := NewPublisher(zp)
	ctx := context.Background()

	doc := protocol.PostDocument{
		Title:       "Zonefile Post — BIND Compatible",
		Date:        time.Date(2026, 12, 3, 15, 0, 0, 0, time.UTC),
		ContentType: protocol.ContentTypeMarkdown,
		Body:        "# BIND Zonefile\n\nServing a blog straight from BIND/NSD/Knot! 🎉\n",
	}
	opts := PublishOptions{
		Domain:   "example.org",
		BlogMeta: protocol.BlogMeta{Title: "Zonefile Blog", Author: "Bob"},
	}

	plan, _, err := pub.PlanPublish(ctx, doc, opts)
	if err != nil {
		t.Fatalf("PlanPublish: %v", err)
	}
	if err := pub.ApplyPlan(ctx, plan); err != nil {
		t.Fatalf("ApplyPlan: %v", err)
	}

	// Re-open zonefile from disk, load into TestServer, and read via native DNS!
	zp2 := provider.NewZonefileProvider(zonePath)
	recs, _, err := zp2.ListManagedTXT(ctx, "example.org")
	if err != nil {
		t.Fatalf("ListManagedTXT from disk: %v", err)
	}
	srv, err := dnsclient.NewTestServer()
	if err != nil {
		t.Fatalf("NewTestServer: %v", err)
	}
	defer srv.Close()
	for _, r := range recs {
		srv.AddTXT(r.Name, r.TTL, r.Value)
	}

	reader := NewReader(dnsclient.NewClient(srv.Addr()))
	got, err := reader.ReadPost(ctx, "example.org", "")
	if err != nil {
		t.Fatalf("ReadPost from zonefile-loaded DNS server: %v", err)
	}
	if got.Body != doc.Body {
		t.Fatalf("zonefile roundtrip body mismatch")
	}
}

func TestCacheSubscriptionsTOFUAndRSSAtom(t *testing.T) {
	srv, err := dnsclient.NewTestServer()
	if err != nil {
		t.Fatalf("NewTestServer: %v", err)
	}
	defer srv.Close()

	mock := provider.NewMockProvider(srv)
	pub := NewPublisher(mock)
	ctx := context.Background()

	kp1, _ := protocol.GenerateKeyPair("k1")
	opts := PublishOptions{
		Domain: "example.org",
		BlogMeta: protocol.BlogMeta{
			Title:  "Feed Blog",
			Author: "Ada",
		},
		SigningKey: &kp1,
	}
	doc := protocol.PostDocument{
		Title:       "Atom & RSS From DNS",
		Date:        time.Date(2026, 12, 3, 18, 0, 0, 0, time.UTC),
		Summary:     "Generated locally without HTTP",
		ContentType: protocol.ContentTypeMarkdown,
		Body:        "# Atom & RSS\n\nNo web server needed.\n",
	}
	plan, _, err := pub.PlanPublish(ctx, doc, opts)
	if err != nil || pub.ApplyPlan(ctx, plan) != nil {
		t.Fatalf("publish failed: %v", err)
	}

	// Test local TTL cache avoids repeat DNS queries
	cacheDir := t.TempDir()
	rawClient := dnsclient.NewClient(srv.Addr())
	cached := NewCachedLookup(rawClient, cacheDir)
	reader := NewReader(cached)

	if _, err := reader.ReadPost(ctx, "example.org", ""); err != nil {
		t.Fatalf("first ReadPost: %v", err)
	}
	queriesAfterFirst := rawClient.QueryCount()
	if err := cached.Save(); err != nil {
		t.Fatalf("cache Save: %v", err)
	}

	// Load fresh CachedLookup from disk
	cached2 := NewCachedLookup(rawClient, cacheDir)
	reader2 := NewReader(cached2)
	if _, err := reader2.ReadPost(ctx, "example.org", ""); err != nil {
		t.Fatalf("cached ReadPost: %v", err)
	}
	if rawClient.QueryCount() != queriesAfterFirst {
		t.Fatalf("expected 0 new DNS queries on cache hit, got %d new", rawClient.QueryCount()-queriesAfterFirst)
	}

	// Test subscriptions + TOFU key pinning + feed + Atom/RSS XML
	cfgDir := t.TempDir()
	store, err := LoadSubscriptions(cfgDir)
	if err != nil {
		t.Fatalf("LoadSubscriptions: %v", err)
	}
	metaRes, err := reader.GetBlogMeta(ctx, "example.org")
	if err != nil {
		t.Fatalf("GetBlogMeta: %v", err)
	}
	if _, added, err := store.Follow("example.org", &metaRes.Meta); err != nil || !added {
		t.Fatalf("Follow failed: added=%v err=%v", added, err)
	}
	if err := store.Save(); err != nil {
		t.Fatalf("Save subscriptions: %v", err)
	}

	feed := reader.FetchFeed(ctx, store.Subscriptions, 5, true)
	if len(feed.Items) != 1 || feed.Items[0].Title != doc.Title {
		t.Fatalf("unexpected feed result: %+v", feed)
	}
	atomXML, err := GenerateAtomFeed("My DNS Feed", "urn:dnsblog:feed", feed.Items)
	if err != nil || !strings.Contains(string(atomXML), "http://www.w3.org/2005/Atom") || !strings.Contains(string(atomXML), "No web server needed.") {
		t.Fatalf("invalid Atom XML: err=%v xml=%s", err, string(atomXML))
	}
	rssXML, err := GenerateRSSFeed("My DNS Feed", "Local DNS feed", feed.Items)
	if err != nil || !strings.Contains(string(rssXML), `<rss version="2.0">`) || !strings.Contains(string(rssXML), "Atom &amp; RSS From DNS") {
		t.Fatalf("invalid RSS XML: err=%v xml=%s", err, string(rssXML))
	}

	// Test TOFU warning on unexpected key change without pk_prev
	kpRogue, _ := protocol.GenerateKeyPair("krogue")
	rogueMeta := metaRes.Meta
	rogueMeta.PublicKey = protocol.FormatPublicKeyField(kpRogue.KeyID, kpRogue.PublicKey)
	rogueMeta.PrevPublicKey = ""
	srv.SetTXT(protocol.BlogRecordName("example.org"), 300, rogueMeta.Encode())

	uncachedReader := NewReader(dnsclient.NewClient(srv.Addr()))
	feed2 := uncachedReader.FetchFeed(ctx, store.Subscriptions, 5, false)
	if len(feed2.Warnings) == 0 || !strings.Contains(feed2.Warnings[0], "SECURITY WARNING") {
		t.Fatalf("expected TOFU security warning on unexpected key change, got %+v", feed2.Warnings)
	}
}

func TestQueryBudgetAndMultiPageArchive(t *testing.T) {
	srv, err := dnsclient.NewTestServer()
	if err != nil {
		t.Fatalf("NewTestServer: %v", err)
	}
	defer srv.Close()

	mock := provider.NewMockProvider(srv)
	pub := NewPublisher(mock)
	ctx := context.Background()
	opts := PublishOptions{
		Domain:          "example.org",
		BlogMeta:        protocol.BlogMeta{Title: "Archive Pagination Blog"},
		ArchivePageSize: 2,
	}

	for i := 1; i <= 5; i++ {
		doc := protocol.PostDocument{
			Title:       fmt.Sprintf("Post #%d", i),
			Date:        time.Date(2026, 12, i, 12, 0, 0, 0, time.UTC),
			ContentType: protocol.ContentTypePlain,
			Body:        fmt.Sprintf("Content of post %d.\n", i),
		}
		plan, _, err := pub.PlanPublish(ctx, doc, opts)
		if err != nil || pub.ApplyPlan(ctx, plan) != nil {
			t.Fatalf("publish post %d failed: %v", i, err)
		}
	}

	reader := NewReader(dnsclient.NewClient(srv.Addr()))
	arch, err := reader.GetArchive(ctx, "example.org")
	if err != nil {
		t.Fatalf("GetArchive: %v", err)
	}
	if arch.Index.Pages != 3 || len(arch.Entries) != 5 {
		t.Fatalf("expected 3 archive pages and 5 entries, got pages=%d entries=%d", arch.Index.Pages, len(arch.Entries))
	}
	if arch.Entries[0].Title != "Post #5" || arch.Entries[4].Title != "Post #1" {
		t.Fatalf("unexpected reverse chronological archive order: %+v", arch.Entries)
	}

	// Enforce tight query budget
	tightReader := NewReader(dnsclient.NewClient(srv.Addr()))
	tightReader.Limits.MaxQueries = 2
	if _, err := tightReader.GetArchive(ctx, "example.org"); err == nil || !strings.Contains(err.Error(), "query budget exceeded") {
		t.Fatalf("expected query budget exceeded error, got %v", err)
	}
}

func TestExampleZoneFileVerifiesLive(t *testing.T) {
	zonePath := filepath.Join("..", "..", "examples", "zones", "example.org.zone")
	zp := provider.NewZonefileProvider(zonePath)
	recs, _, err := zp.ListManagedTXT(context.Background(), "example.org")
	if err != nil {
		t.Fatalf("load example zonefile: %v", err)
	}
	if len(recs) == 0 {
		t.Fatal("example zonefile contained no managed records")
	}

	srv, err := dnsclient.NewTestServer()
	if err != nil {
		t.Fatalf("NewTestServer: %v", err)
	}
	defer srv.Close()
	for _, r := range recs {
		srv.AddTXT(r.Name, r.TTL, r.Value)
	}

	reader := NewReader(dnsclient.NewClient(srv.Addr()))
	report := reader.VerifyBlog(context.Background(), "example.org")
	if !report.OK || len(report.Posts) != 2 {
		t.Fatalf("example zonefile failed VerifyBlog: %+v", report)
	}
}
