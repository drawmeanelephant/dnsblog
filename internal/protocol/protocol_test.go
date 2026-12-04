package protocol

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

func TestEscapeRoundTrip(t *testing.T) {
	cases := []string{
		"Simple ASCII title",
		"Café ☕ & 東京 📡",
		`quotes "and" \backslashes\; semi=equals %percent`,
		"line1\nline2\r\ttab",
		"",
		"🚀🔥🌍✨🎉",
	}
	for _, in := range cases {
		enc := EscapeValue(in)
		for i := 0; i < len(enc); i++ {
			c := enc[i]
			if c < 0x20 || c > 0x7E || c == ';' || c == '=' || c == '"' || c == '\\' {
				t.Fatalf("encoded value %q contains unsafe byte 0x%02x", enc, c)
			}
		}
		dec, err := UnescapeValue(enc)
		if err != nil {
			t.Fatalf("UnescapeValue(%q) error: %v", enc, err)
		}
		if dec != in {
			t.Fatalf("roundtrip mismatch: got %q, want %q", dec, in)
		}
	}
}

func TestUnescapeRejectsMalformed(t *testing.T) {
	bad := []string{"%", "%2", "%ZZ", "%FF%FE"}
	for _, s := range bad {
		if _, err := UnescapeValue(s); err == nil {
			t.Fatalf("expected error for malformed escape %q", s)
		}
	}
}

func TestRecordEncodeParseRoundTrips(t *testing.T) {
	kp, err := GenerateKeyPair("")
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	kpPrev, err := GenerateKeyPair("oldkey")
	if err != nil {
		t.Fatalf("GenerateKeyPair prev: %v", err)
	}

	meta := BlogMeta{
		Version:       ProtocolVersion,
		Title:         "Packet Dispatch — 📡",
		Description:   `Notes over DNS; "zero" HTTP=required`,
		Author:        "Ada Lovelace",
		Lang:          "en",
		URL:           "dns://example.org",
		PublicKey:     FormatPublicKeyField(kp.KeyID, kp.PublicKey),
		PrevPublicKey: FormatPublicKeyField(kpPrev.KeyID, kpPrev.PublicKey),
	}
	gotMeta, err := ParseBlogMeta(meta.Encode())
	if err != nil {
		t.Fatalf("ParseBlogMeta: %v", err)
	}
	if gotMeta != meta {
		t.Fatalf("BlogMeta mismatch:\ngot  %+v\nwant %+v", gotMeta, meta)
	}

	now := time.Date(2026, 12, 3, 18, 0, 0, 0, time.UTC)
	body := []byte("# Hello DNS 🌍\n\nThis post has **Unicode**, emoji 🎉, and `code`.\n" + strings.Repeat("DNS carries text cleanly across resolvers. ", 80))
	encoded, err := EncodePostContent(body, ChunkOptions{Compression: CompressAuto})
	if err != nil {
		t.Fatalf("EncodePostContent: %v", err)
	}
	if encoded.Encoding != EncodingZlibBase64URL {
		t.Fatalf("expected zlib+b64u compression for repetitive post, got %s", encoded.Encoding)
	}
	if len(encoded.Chunks) >= 3 {
		t.Fatalf("expected high record utilization (<3 chunks for ~3.5KB post), got %d chunks", len(encoded.Chunks))
	}

	postID := GeneratePostID("Hello DNS 🌍", now, encoded.SHA256)
	if err := ValidatePostID(postID); err != nil {
		t.Fatalf("generated invalid post ID %q: %v", postID, err)
	}

	manifest := PostManifest{
		Version:        ProtocolVersion,
		ID:             postID,
		Title:          "Hello DNS 🌍",
		Timestamp:      now,
		Author:         "Ada",
		Summary:        "Testing DNSBLOG/1; semicolons=ok",
		Tags:           []string{"dns", "protocols", "utf-8"},
		ContentType:    ContentTypeMarkdown,
		Encoding:       encoded.Encoding,
		Chunks:         len(encoded.Chunks),
		Size:           encoded.Size,
		CompressedSize: encoded.CompressedSize,
		SHA256:         encoded.SHA256,
	}
	if err := SignManifest("example.org", &manifest, kp); err != nil {
		t.Fatalf("SignManifest: %v", err)
	}

	gotManifest, err := ParsePostManifest(manifest.Encode(), postID)
	if err != nil {
		t.Fatalf("ParsePostManifest: %v", err)
	}
	if gotManifest.SHA256 != manifest.SHA256 || gotManifest.Signature != manifest.Signature || len(gotManifest.Tags) != 3 {
		t.Fatalf("manifest mismatch:\ngot  %+v\nwant %+v", gotManifest, manifest)
	}

	keys, err := ExtractBlogKeys(gotMeta)
	if err != nil {
		t.Fatalf("ExtractBlogKeys: %v", err)
	}
	ver := VerifyManifestSignature("example.org", gotManifest, keys)
	if ver.State != SigValid {
		t.Fatalf("expected SigValid, got %+v", ver)
	}

	crossDomainVer := VerifyManifestSignature("evil.example", gotManifest, keys)
	if crossDomainVer.State != SigInvalid {
		t.Fatalf("expected cross-domain replay to fail signature, got %+v", crossDomainVer)
	}

	tampered := gotManifest
	tampered.Title = "Tampered Title"
	if v := VerifyManifestSignature("example.org", tampered, keys); v.State != SigInvalid {
		t.Fatalf("expected tampered title to fail signature, got %+v", v)
	}

	rrsets := make([][]string, len(encoded.Chunks))
	for i, ch := range encoded.Chunks {
		for _, p := range ch.Parts {
			rrsets[i] = append(rrsets[i], p.Encode())
		}
	}
	reconstructed, err := ReassembleChunks(gotManifest, rrsets, DefaultLimits())
	if err != nil {
		t.Fatalf("ReassembleChunks: %v", err)
	}
	if !bytes.Equal(reconstructed, body) {
		t.Fatalf("reconstructed body differs from original")
	}

	latest := LatestPointer{
		Version:   ProtocolVersion,
		ID:        postID,
		Timestamp: now,
		Title:     manifest.Title,
		SHA256:    manifest.SHA256,
		Seq:       1,
	}
	gotLatest, err := ParseLatestPointer(latest.Encode())
	if err != nil || gotLatest != latest {
		t.Fatalf("LatestPointer roundtrip failed: got %+v, err=%v", gotLatest, err)
	}

	idx := ArchiveIndex{Version: ProtocolVersion, Pages: 1, Total: 2, Seq: 2, Updated: now}
	gotIdx, err := ParseArchiveIndex(idx.Encode())
	if err != nil || gotIdx != idx {
		t.Fatalf("ArchiveIndex roundtrip failed: got %+v, err=%v", gotIdx, err)
	}

	page := ArchivePage{
		Version: ProtocolVersion,
		Page:    0,
		Seq:     2,
		Entries: []ArchiveEntry{
			{ID: postID, Timestamp: now, Title: "First | With Pipe; & Emoji 🌍"},
			{ID: "2026-12-01-older-deadbeef", Timestamp: now.Add(-48 * time.Hour), Title: "Older Post"},
		},
	}
	gotPage, err := ParseArchivePageRRSet([]string{"v=spf1 include:example.org ~all", page.Encode()}, 0)
	if err != nil {
		t.Fatalf("ParseArchivePageRRSet: %v", err)
	}
	if len(gotPage.Entries) != 2 || gotPage.Entries[0].Title != page.Entries[0].Title {
		t.Fatalf("ArchivePage mismatch: %+v", gotPage)
	}
}

func TestStrict255ModeAndUnorderedParts(t *testing.T) {
	body := []byte("Strict 255-byte TXT record mode test with unicode: 日本語 🚀 " + strings.Repeat("abcdefghij0123456789", 100))
	encoded, err := EncodePostContent(body, ChunkOptions{
		MaxChunkDataSize: 700,
		MaxTXTBytes:      255,
		Compression:      CompressNone,
	})
	if err != nil {
		t.Fatalf("EncodePostContent: %v", err)
	}
	rrsets := make([][]string, len(encoded.Chunks))
	for i, ch := range encoded.Chunks {
		if len(ch.Parts) < 2 {
			t.Fatalf("expected multi-part chunk in strict-255 mode, got %d parts", len(ch.Parts))
		}
		for p := len(ch.Parts) - 1; p >= 0; p-- {
			txt := ch.Parts[p].Encode()
			if len(txt) > 255 {
				t.Fatalf("strict-255 part exceeded 255 bytes: %d", len(txt))
			}
			rrsets[i] = append(rrsets[i], txt)
		}
		rrsets[i] = append(rrsets[i], "unrelated-txt-record=ignored")
	}

	manifest := PostManifest{
		Version:        ProtocolVersion,
		ID:             "2026-12-03-strict-12345678",
		Title:          "Strict 255",
		Timestamp:      time.Now().UTC(),
		ContentType:    ContentTypePlain,
		Encoding:       encoded.Encoding,
		Chunks:         len(encoded.Chunks),
		Size:           encoded.Size,
		CompressedSize: encoded.CompressedSize,
		SHA256:         encoded.SHA256,
	}
	got, err := ReassembleChunks(manifest, rrsets, DefaultLimits())
	if err != nil {
		t.Fatalf("ReassembleChunks with reversed parts: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("reassembled body mismatch")
	}

	rrsetsMissing := make([][]string, len(rrsets))
	copy(rrsetsMissing, rrsets)
	rrsetsMissing[0] = rrsets[0][1:]
	if _, err := ReassembleChunks(manifest, rrsetsMissing, DefaultLimits()); err == nil {
		t.Fatalf("expected error when a chunk part is missing")
	}
}

func TestKeyRotationAndUntrustedLimits(t *testing.T) {
	oldKey, _ := GenerateKeyPair("k1")
	newKey, _ := GenerateKeyPair("k2")
	meta := BlogMeta{
		Version:       ProtocolVersion,
		Title:         "Rotating Blog",
		PublicKey:     FormatPublicKeyField(newKey.KeyID, newKey.PublicKey),
		PrevPublicKey: FormatPublicKeyField(oldKey.KeyID, oldKey.PublicKey),
	}
	keys, err := ExtractBlogKeys(meta)
	if err != nil {
		t.Fatalf("ExtractBlogKeys: %v", err)
	}
	m := PostManifest{
		Version:     ProtocolVersion,
		ID:          "2026-12-01-old-12345678",
		Title:       "Signed with Old Key",
		Timestamp:   time.Now().UTC(),
		ContentType: ContentTypeMarkdown,
		Encoding:    EncodingBase64URL,
		Chunks:      0,
		Size:        0,
		SHA256:      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	}
	if err := SignManifest("example.org", &m, oldKey); err != nil {
		t.Fatalf("SignManifest: %v", err)
	}
	if v := VerifyManifestSignature("example.org", m, keys); v.State != SigValid {
		t.Fatalf("expected old key signature to verify via pk_prev, got %+v", v)
	}

	if v := VerifyManifestSignature("example.org", m, map[string]ed25519.PublicKey{}); v.State != SigUnknownKey {
		t.Fatalf("expected SigUnknownKey when key absent, got %+v", v)
	}

	oversized := m
	oversized.Size = 1024 * 1024
	if _, err := ReassembleChunks(oversized, nil, Limits{MaxPostSize: 1024}); err == nil {
		t.Fatalf("expected error for oversized post")
	}
}

func TestIsManagedName(t *testing.T) {
	if !IsManagedName("_blog.example.org", "example.org") {
		t.Fatal("expected _blog.example.org to be managed")
	}
	if !IsManagedName("c0.post1._post._blog.example.org.", "example.org") {
		t.Fatal("expected chunk record to be managed")
	}
	if IsManagedName("example.org", "example.org") || IsManagedName("www.example.org", "example.org") || IsManagedName("_dmarc.example.org", "example.org") {
		t.Fatal("unrelated DNS records must never be considered managed")
	}
}

func TestParsePostFile(t *testing.T) {
	raw := []byte("---\ntitle: \"The Web Is Optional\"\ndate: 2026-12-03T12:00:00Z\nauthor: Ada\ntags: [dns, minimalism]\nsummary: A note on DNS publishing\n---\n\n# The Web Is Optional\n\nBody text.\n")
	doc, err := ParsePostFile(raw, "post.md")
	if err != nil {
		t.Fatalf("ParsePostFile: %v", err)
	}
	if doc.Title != "The Web Is Optional" || doc.Author != "Ada" || len(doc.Tags) != 2 || doc.ContentType != ContentTypeMarkdown {
		t.Fatalf("unexpected doc: %+v", doc)
	}
}
