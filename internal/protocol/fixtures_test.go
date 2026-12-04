package protocol

import (
	"bytes"
	"compress/zlib"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fixtureFile struct {
	Protocol string `json:"protocol"`
	Domain   string `json:"domain"`
	Escape   []struct {
		Raw     string `json:"raw"`
		Escaped string `json:"escaped"`
	} `json:"escape_vectors"`
	BlogMetaTXT    string `json:"blog_meta_txt"`
	SigningSeedHex string `json:"signing_seed_hex"`
	SigningPayload string `json:"canonical_signing_payload"`
	SignedPost     struct {
		PostID       string     `json:"post_id"`
		ManifestTXT  string     `json:"manifest_txt"`
		ChunkRRSets  [][]string `json:"chunk_rrsets"`
		ExpectedBody string     `json:"expected_body"`
	} `json:"signed_post"`
	LatestTXT       string   `json:"latest_txt"`
	ArchiveIndexTXT string   `json:"archive_index_txt"`
	ArchivePage0TXT []string `json:"archive_page0_rrset"`
}

func TestProtocolFixtures(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "fixtures", "dnsblog1_vectors.json")
	if os.Getenv("UPDATE_FIXTURES") == "1" {
		writeCanonicalFixture(t, path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %s: %v", path, err)
	}
	var fx fixtureFile
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}
	if fx.Protocol != ProtocolVersion {
		t.Fatalf("unexpected fixture protocol %q", fx.Protocol)
	}

	for _, ev := range fx.Escape {
		if got := EscapeValue(ev.Raw); got != ev.Escaped {
			t.Fatalf("EscapeValue(%q) = %q, want %q", ev.Raw, got, ev.Escaped)
		}
		gotRaw, err := UnescapeValue(ev.Escaped)
		if err != nil || gotRaw != ev.Raw {
			t.Fatalf("UnescapeValue(%q) = %q (err=%v), want %q", ev.Escaped, gotRaw, err, ev.Raw)
		}
	}

	meta, err := ParseBlogMeta(fx.BlogMetaTXT)
	if err != nil {
		t.Fatalf("ParseBlogMeta fixture: %v", err)
	}
	keys, err := ExtractBlogKeys(meta)
	if err != nil {
		t.Fatalf("ExtractBlogKeys fixture: %v", err)
	}

	manifest, err := ParsePostManifest(fx.SignedPost.ManifestTXT, fx.SignedPost.PostID)
	if err != nil {
		t.Fatalf("ParsePostManifest fixture: %v", err)
	}
	if gotPayload := string(CanonicalSigningPayload(fx.Domain, manifest)); gotPayload != fx.SigningPayload {
		t.Fatalf("canonical signing payload mismatch:\ngot:\n%s\nwant:\n%s", gotPayload, fx.SigningPayload)
	}
	ver := VerifyManifestSignature(fx.Domain, manifest, keys)
	if ver.State != SigValid {
		t.Fatalf("fixture signature verification failed: %+v", ver)
	}

	body, err := ReassembleChunks(manifest, fx.SignedPost.ChunkRRSets, DefaultLimits())
	if err != nil {
		t.Fatalf("ReassembleChunks fixture: %v", err)
	}
	if string(body) != fx.SignedPost.ExpectedBody {
		t.Fatalf("fixture body mismatch:\ngot:  %q\nwant: %q", string(body), fx.SignedPost.ExpectedBody)
	}

	if _, err := ParseLatestPointer(fx.LatestTXT); err != nil {
		t.Fatalf("ParseLatestPointer fixture: %v", err)
	}
	if _, err := ParseArchiveIndex(fx.ArchiveIndexTXT); err != nil {
		t.Fatalf("ParseArchiveIndex fixture: %v", err)
	}
	page, err := ParseArchivePageRRSet(fx.ArchivePage0TXT, 0)
	if err != nil || len(page.Entries) == 0 {
		t.Fatalf("ParseArchivePageRRSet fixture: %+v err=%v", page, err)
	}
}

func TestDecompressionBombRejected(t *testing.T) {
	// Compress 512 KiB of zeroes into a tiny zlib stream, then lie in manifest.Size = 64
	huge := bytes.Repeat([]byte("A"), 512*1024)
	var buf bytes.Buffer
	zw, _ := zlib.NewWriterLevel(&buf, zlib.BestCompression)
	_, _ = zw.Write(huge)
	_ = zw.Close()
	compressed := buf.Bytes()

	sum := sha256.Sum256(huge)
	b64 := base64.RawURLEncoding.EncodeToString(compressed)
	chunk := ChunkPart{
		Version:    ProtocolVersion,
		ChunkIndex: 0,
		PartIndex:  0,
		PartCount:  1,
		Data:       b64,
	}
	manifest := PostManifest{
		Version:        ProtocolVersion,
		ID:             "2026-12-03-bomb-12345678",
		Title:          "Bomb",
		Timestamp:      time.Now().UTC(),
		ContentType:    ContentTypePlain,
		Encoding:       EncodingZlibBase64URL,
		Chunks:         1,
		Size:           64, // claims 64 bytes while zlib expands to 512 KiB!
		CompressedSize: len(compressed),
		SHA256:         hex.EncodeToString(sum[:]),
	}
	_, err := ReassembleChunks(manifest, [][]string{{chunk.Encode()}}, Limits{MaxPostSize: 4096})
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected decompression bomb error, got %v", err)
	}
}

func writeCanonicalFixture(t *testing.T, path string) {
	t.Helper()
	seedHex := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	seed, _ := hex.DecodeString(seedHex)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	kp := KeyPair{KeyID: "ktest01", PublicKey: pub, PrivateKey: priv}

	domain := "example.org"
	meta := BlogMeta{
		Version:     ProtocolVersion,
		Title:       "DNS Dispatch",
		Description: "The web is optional; DNS=enough.",
		Author:      "Ada Lovelace",
		Lang:        "en",
		PublicKey:   FormatPublicKeyField(kp.KeyID, kp.PublicKey),
	}

	ts := time.Date(2026, 12, 3, 18, 0, 0, 0, time.UTC)
	body := "# The Web Is Optional 🌍\n\nPublishing plain text and Markdown over DNS TXT records — café ☕.\n"
	enc, err := EncodePostContent([]byte(body), ChunkOptions{
		MaxChunkDataSize: 900,
		MaxTXTBytes:      120,
		Compression:      CompressNone,
	})
	if err != nil {
		t.Fatal(err)
	}
	postID := GeneratePostID("The Web Is Optional", ts, enc.SHA256)
	manifest := PostManifest{
		Version:        ProtocolVersion,
		ID:             postID,
		Title:          "The Web Is Optional 🌍",
		Timestamp:      ts,
		Author:         "Ada Lovelace",
		Summary:        "Canonical DNSBLOG/1 test vector",
		Tags:           []string{"dns", "spec"},
		ContentType:    ContentTypeMarkdown,
		Encoding:       enc.Encoding,
		Chunks:         len(enc.Chunks),
		Size:           enc.Size,
		CompressedSize: enc.CompressedSize,
		SHA256:         enc.SHA256,
	}
	if err := SignManifest(domain, &manifest, kp); err != nil {
		t.Fatal(err)
	}

	// Intentionally store chunk parts in reverse order in fixture to test unordered RRset reassembly!
	rrsets := make([][]string, len(enc.Chunks))
	for i, ch := range enc.Chunks {
		for p := len(ch.Parts) - 1; p >= 0; p-- {
			rrsets[i] = append(rrsets[i], ch.Parts[p].Encode())
		}
	}

	latest := LatestPointer{
		Version:   ProtocolVersion,
		ID:        postID,
		Timestamp: ts,
		Title:     manifest.Title,
		SHA256:    manifest.SHA256,
		Seq:       1,
	}
	idx := ArchiveIndex{
		Version: ProtocolVersion,
		Pages:   1,
		Total:   1,
		Seq:     1,
		Updated: ts,
	}
	page0 := ArchivePage{
		Version: ProtocolVersion,
		Page:    0,
		Seq:     1,
		Entries: []ArchiveEntry{{ID: postID, Timestamp: ts, Title: manifest.Title}},
	}

	fx := fixtureFile{
		Protocol:        ProtocolVersion,
		Domain:          domain,
		BlogMetaTXT:     meta.Encode(),
		SigningSeedHex:  seedHex,
		SigningPayload:  string(CanonicalSigningPayload(domain, manifest)),
		LatestTXT:       latest.Encode(),
		ArchiveIndexTXT: idx.Encode(),
		ArchivePage0TXT: []string{page0.Encode()},
	}
	fx.Escape = []struct {
		Raw     string `json:"raw"`
		Escaped string `json:"escaped"`
	}{
		{Raw: "Simple Title", Escaped: EscapeValue("Simple Title")},
		{Raw: `a=b; "c" \d %e`, Escaped: EscapeValue(`a=b; "c" \d %e`)},
		{Raw: "Café ☕ 🌍", Escaped: EscapeValue("Café ☕ 🌍")},
	}
	fx.SignedPost.PostID = postID
	fx.SignedPost.ManifestTXT = manifest.Encode()
	fx.SignedPost.ChunkRRSets = rrsets
	fx.SignedPost.ExpectedBody = body

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := json.MarshalIndent(fx, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, '\n')
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFixtureDeterministicSeedHelper(t *testing.T) {
	// Ensures deterministic key generation from seed matches fixture contract
	seed, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	if len(pub) != ed25519.PublicKeySize {
		t.Fatal("invalid pubkey")
	}
}
