# DNSBLOG/1 Protocol Specification

**Status:** Draft 1.0  
**Protocol Identifier:** `dnsblog/1`  
**Transport:** DNS (RFC 1035) TXT resource records over UDP (EDNS0, RFC 6891) with TCP fallback (RFC 1035 §4.2.2)

This specification defines `DNSBLOG/1`, an open, versioned protocol for publishing and reading compact plain-text and Markdown blog posts exclusively through DNS TXT records. An independent developer can implement a fully interoperable `DNSBLOG/1` publisher or reader from this document and the canonical test vectors in `testdata/fixtures/dnsblog1_vectors.json`.

---

## 1. Conventions and Terminology

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, **SHOULD NOT**, and **MAY** are to be interpreted as described in RFC 2119.

- **Domain (`<domain>`)**: A normalized, lowercase DNS domain name without a trailing dot (e.g. `example.org` or `notes.example.org`), valid under RFC 1123 and at most 253 octets.
- **Post ID (`<post-id>`)**: A single DNS label identifying an immutable post. It **MUST** be 1–63 characters of lowercase ASCII letters (`a-z`), digits (`0-9`), and hyphens (`-`), starting and ending with an alphanumeric character.
- **Managed Namespace**: `_blog.<domain>` and all descendant owner names (`*._blog.<domain>`). Publishers **MUST NOT** modify or delete records outside this namespace.

---

## 2. DNS Namespace

All `DNSBLOG/1` records are `IN TXT` resource records under `_blog.<domain>`:

| Owner Name | Mutability | Recommended TTL | Purpose |
| :--- | :--- | :--- | :--- |
| `_blog.<domain>` | Mutable | 300s | Blog metadata, protocol version, and optional Ed25519 public keys |
| `_latest._blog.<domain>` | Mutable | 300s | Pointer to the most recently published post |
| `_index._blog.<domain>` | Mutable | 300s | Archive index root (page count, total post count, sequence number) |
| `_p<page>._index._blog.<domain>` | Mutable | 300s | Paginated reverse-chronological archive entries (`_p0` is newest) |
| `<post-id>._post._blog.<domain>` | **Immutable** | 86400s | Post manifest (metadata, chunk count, size, SHA-256, optional signature) |
| `c<chunk>._post` (`c<chunk>.<post-id>._post._blog.<domain>`) | **Immutable** | 86400s | Post content chunk (`c0`, `c1`, ..., `c{chunks-1}`) |

---

## 3. Wire Representation and TXT Record Handling

### 3.1 Single TXT Record Character-Strings
Per RFC 1035 §3.3.14, a single `TXT` resource record contains one or more length-prefixed `<character-string>` elements, each 0–255 octets long.

- **Readers MUST** concatenate all `<character-string>` elements within a single `TXT` resource record in wire order, with no separator, to produce that record's logical string value.
- **Publishers SHOULD** pack multi-string TXT records (default ~900 bytes across 4 character-strings of ≤255 octets) to optimize DNS record utilization and keep each DNS response within the 1232-byte EDNS0 UDP payload budget (DNS Flag Day 2020).
- Where a DNS host restricts individual TXT records to 255 bytes, publishers **MAY** emit multiple TXT records at the same chunk owner name using the part index field `p=<part>/<count>` (Section 5.6).

### 3.2 Unordered TXT RRsets
DNS resolvers and authoritative servers may return records within a multi-record `TXT` RRset in arbitrary order.

- Readers **MUST NOT** depend on RRset ordering.
- Readers **MUST** ignore TXT records in an RRset that do not begin with a valid `DNSBLOG/1` `v=dnsblog/1` field (allowing coexistence with unrelated TXT records).

### 3.3 UDP, EDNS0, and TCP Fallback
- Readers **SHOULD** include an EDNS0 `OPT` pseudo-record (RFC 6891) advertising a UDP payload size of `1232` octets, and **MAY** set the `DO` (DNSSEC OK) bit to inspect the resolver's `AD` flag.
- If a UDP response arrives with the truncation bit `TC=1`, readers **MUST** retry the exact query over DNS-over-TCP (2-byte big-endian length prefix per RFC 1035 §4.2.2).
- Readers **MUST** validate that the response transaction ID matches the query, `QR=1`, and the response question matches the queried owner name.

---

## 4. Key-Value Encoding and Escaping

Every `DNSBLOG/1` TXT record value is a deterministic, ASCII-safe semicolon-delimited sequence of `key=value` pairs:

```text
key1=value1;key2=value2;...
```

### 4.1 Grammar Rules
- Keys **MUST** match `[a-z0-9_-]+`.
- Duplicate keys within a single TXT record **MUST** be rejected.
- Optional empty fields **SHOULD** be omitted rather than serialized as `key=`.
- Unknown keys **SHOULD** be ignored by readers for forward compatibility unless a specific record schema forbids them.

### 4.2 Value Escaping
To eliminate quoting, backslash, and non-ASCII mangling discrepancies across DNS hosting providers and BIND zone parsers, all free-text metadata values use deterministic UTF-8 byte percent-encoding:

- Printable ASCII bytes `0x20`–`0x7E` **EXCEPT** `%` (`0x25`), `;` (`0x3B`), `=` (`0x3D`), `"` (`0x22`), and `\` (`0x5C`) are emitted literally. (Spaces `0x20` remain literal spaces for readability in tools such as `dig`.)
- `%`, `;`, `=`, `"`, `\`, all control bytes (`< 0x20` or `0x7F`), and all non-ASCII UTF-8 bytes (`>= 0x80`) **MUST** be encoded as uppercase `%XX` hexadecimal byte escapes.
- Decoders **MUST** decode `%XX` (case-insensitive hex digits), reject malformed/truncated `%` escapes, and validate that the resulting byte sequence is valid UTF-8.

Example:
- Raw: `Café ☕; a=b "c"`
- Escaped: `Caf%C3%A9 %E2%98%95%3B a%3Db %22c%22`

Because `"` and `\` never appear in valid `DNSBLOG/1` values, records are immune to provider double-escaping hazards while remaining readable in plain DNS queries.

---

## 5. Record Schemas

### 5.1 Blog Metadata: `_blog.<domain>`
| Key | Required | Description |
| :--- | :--- | :--- |
| `v` | Yes | Literal `dnsblog/1` |
| `title` | Yes | Escaped UTF-8 blog title (non-empty) |
| `desc` | No | Escaped UTF-8 blog description |
| `author` | No | Escaped UTF-8 default author name |
| `lang` | No | BCP-47 language tag (e.g. `en`) |
| `url` | No | Escaped informational URL or contact URI |
| `pk` | No | Active Ed25519 public key formatted as `<kid>:<base64url-32bytes>` |
| `pk_prev` | No | Previous Ed25519 public key for graceful key rotation (`<kid>:<base64url-32bytes>`) |

Key IDs (`<kid>`) **MUST** match `[a-z0-9_-]{1,32}`. Public keys use unpadded Base64URL (RFC 4648 §5) over the raw 32-byte Ed25519 public key.

### 5.2 Latest Pointer: `_latest._blog.<domain>`
| Key | Required | Description |
| :--- | :--- | :--- |
| `v` | Yes | Literal `dnsblog/1` |
| `id` | Yes | Post ID of the latest published post |
| `ts` | Yes | Publication timestamp in UTC RFC 3339 format (`YYYY-MM-DDTHH:MM:SSZ`) |
| `title` | Yes | Escaped UTF-8 post title |
| `sha256` | Yes | 64-char lowercase hex SHA-256 digest of the canonical uncompressed UTF-8 body |
| `seq` | No | Monotonically increasing unsigned 64-bit publication sequence number |

### 5.3 Archive Index Root: `_index._blog.<domain>`
| Key | Required | Description |
| :--- | :--- | :--- |
| `v` | Yes | Literal `dnsblog/1` |
| `pages` | Yes | Non-negative integer count of archive pages (`_p0` through `_p{pages-1}`) |
| `total` | Yes | Total number of indexed posts across all pages |
| `seq` | No | Monotonic publication sequence number |
| `updated` | No | Last archive update timestamp in UTC RFC 3339 format |

### 5.4 Archive Page: `_p<page>._index._blog.<domain>`
| Key | Required | Description |
| :--- | :--- | :--- |
| `v` | Yes | Literal `dnsblog/1` |
| `page` | Yes | 0-based page integer matching `<page>` in owner name |
| `seq` | No | Monotonic publication sequence number |
| `n` | Yes | Total number of entries on this page |
| `e<k>` | Yes (for `0 <= k < n`) | Entry formatted as `<post-id>|<rfc3339-utc>|<escaped-title>` |

Readers **MUST** split each `e<k>` value on the first two `|` characters (`SplitN(val, "|", 3)`), allowing literal `|` inside titles. If an archive page RRset spans multiple TXT records, readers merge `e<k>` entries across all matching `v=dnsblog/1;page=<page>` records and verify completeness for `k = 0 .. n-1`.

### 5.5 Post Manifest: `<post-id>._post._blog.<domain>`
| Key | Required | Description |
| :--- | :--- | :--- |
| `v` | Yes | Literal `dnsblog/1` |
| `id` | Yes | Post ID; **MUST** equal the queried `<post-id>` label |
| `title` | Yes | Escaped UTF-8 post title |
| `ts` | Yes | Publication timestamp in UTC RFC 3339 format |
| `author` | No | Escaped UTF-8 author name |
| `summary` | No | Escaped UTF-8 short excerpt |
| `tags` | No | Comma-separated escaped tags |
| `ct` | No | Content type: `text/markdown` (default) or `text/plain` |
| `enc` | Yes | Payload encoding: `zlib+b64u` or `b64u` |
| `chunks` | Yes | Non-negative integer count of chunk owner names (`c0` .. `c{chunks-1}`) |
| `size` | Yes | Exact byte length of reconstructed uncompressed UTF-8 body |
| `csize` | Yes | Exact byte length of payload stream before Base64URL encoding |
| `sha256` | Yes | 64-char lowercase hex SHA-256 digest of reconstructed uncompressed UTF-8 body |
| `kid` | No | Ed25519 key identifier (required if `sig` is present) |
| `sig` | No | Unpadded Base64URL Ed25519 signature (64 raw bytes) |
| `replaces` | No | Optional previous `<post-id>` superseded by this immutable revision |

Recommended post-id derivation: `<YYYY-MM-DD>-<ascii-slug>-<first-8-hex-of-sha256>`, truncated to ≤63 characters. Because the content digest is embedded in the post ID, revisions produce a new immutable owner name instead of mutating live chunks.

### 5.6 Post Content Chunk: `c<index>.<post-id>._post._blog.<domain>`
| Key | Required | Description |
| :--- | :--- | :--- |
| `v` | Yes | Literal `dnsblog/1` |
| `i` | Yes | 0-based chunk index matching `c<index>` in owner name |
| `p` | Yes | Part position `<part>/<count>` (`0 <= part < count`) |
| `d` | Yes | Non-empty slice of the unpadded Base64URL payload string |

---

## 6. Deterministic Serialization, Chunking, and Reconstruction

### 6.1 Publishing Algorithm
Given UTF-8 body bytes `B`:
1. Validate `B` is valid UTF-8. Compute `size = len(B)` and `sha256 = lowercase_hex(SHA-256(B))`.
2. Select encoding:
   - If compression is enabled, compute RFC 1950 `zlib` stream `Z = zlib(B)`. If `len(Z) < len(B)` (or forced), set `enc = "zlib+b64u"` and `P = Z`; otherwise set `enc = "b64u"` and `P = B`.
   - Set `csize = len(P)`.
3. Encode `E = base64url_nopad(P)` (RFC 4648 §5, alphabet `A-Z`, `a-z`, `0-9`, `-`, `_`).
4. Split `E` into `chunks = ceil(len(E) / maxChunkData)` slices (default `maxChunkData = 900`). If `len(E) == 0`, `chunks = 0`.
5. For each chunk `i` (`0 <= i < chunks`):
   - In standard multi-string mode, emit one TXT record at `c<i>.<post-id>._post._blog.<domain>`: `v=dnsblog/1;i=<i>;p=0/1;d=<slice>`.
   - In strict 255-byte TXT mode, split `<slice>` into `count` parts so each `v=dnsblog/1;i=<i>;p=<part>/<count>;d=<subslice>` is ≤255 bytes, and emit all parts as TXT records at `c<i>.<post-id>._post._blog.<domain>`.

### 6.2 Reconstruction Algorithm
Given manifest `M` and configured safety limits (`MaxPostSize`, `MaxChunks`, `MaxPartsPerChunk`):
1. **Before querying any chunk**, reject `M` if `M.size > MaxPostSize`, `M.chunks > MaxChunks`, or `M.csize > MaxPostSize * 2 + 1024`.
2. For each `i` from `0` to `M.chunks - 1`:
   - Query `TXT` for `c<i>.<post-id>._post._blog.<domain>`.
   - Concatenate character-strings within each returned TXT RR.
   - Parse all TXT records with `v=dnsblog/1`. Verify `cp.i == i`, `1 <= cp.count <= MaxPartsPerChunk`, consistent `cp.count` across all parts, and no conflicting duplicate `cp.part`.
   - Verify all parts `0 .. cp.count-1` are present. Concatenate `cp.d` in ascending `part` order.
3. Concatenate all chunk strings in ascending `i` order to obtain `E`.
4. Decode `P = base64url_nopad_decode(E)`. Verify `len(P) == M.csize`.
5. If `M.enc == "zlib+b64u"`, decompress `P` with a hard output limit of `min(M.size, MaxPostSize) + 1` bytes (preventing decompression bombs) to obtain `B`. Otherwise `B = P`.
6. Verify `len(B) == M.size`, `utf8_valid(B)`, and `SHA-256(B) == M.sha256`.

---

## 7. Publishing Ordering and Eventual Consistency

DNS caches both positive answers and negative answers (`NXDOMAIN`, RFC 2308) independently across resolvers. To prevent concurrent readers from seeing dangling pointers or caching `NXDOMAIN` for not-yet-published chunks, publishers **MUST** execute DNS writes in the following strict order:

1. **Chunks (`c0..c{N-1}.<post-id>._post._blog.<domain>`)** — immutable, high TTL.
2. **Post Manifest (`<post-id>._post._blog.<domain>`)** — immutable, high TTL.
3. **Blog Metadata (`_blog.<domain>`)** — mutable, low TTL (if created or modified).
4. **Archive Pages (`_p0.._p{k}._index._blog.<domain>`)** — mutable, low TTL.
5. **Archive Root (`_index._blog.<domain>`)** — mutable, low TTL.
6. **Latest Pointer (`_latest._blog.<domain>`)** — mutable, low TTL (**ALWAYS LAST**).
7. **Optional Cleanup** — only after discovery pointers succeed, and only with explicit user confirmation.

If publishing fails or is interrupted during steps 1–5, `_latest` continues pointing to the previous consistent post. Re-running publication discovers existing identical immutable records and idempotently completes remaining writes.

### Detecting Stale / Skewed Caches
- Readers comparing `_latest` against `<post-id>._post._blog.<domain>` **SHOULD** warn if `_latest.sha256 != manifest.sha256`.
- Readers fetching `_index` and `_p<n>` **SHOULD** warn if `page.seq != index.seq` or `len(entries) != index.total`.

---

## 8. Cryptographic Signatures and Trust Model

### 8.1 Canonical Ed25519 Signing Input
When signing a post manifest, the publisher computes an Ed25519 signature (RFC 8032) over the exact UTF-8 bytes of the following newline-delimited (`\n`, LF, no trailing newline) canonical payload:

```text
DNSBLOG/1-SIG
domain=<normalized-lowercase-domain>
id=<post-id>
ts=<rfc3339-utc-timestamp>
title=<escaped-title>
author=<escaped-author>
ct=<content-type>
size=<decimal-uncompressed-byte-length>
sha256=<64-char-lowercase-hex-digest>
```

Binding `domain` prevents cross-domain replay attacks. Binding `title`, `author`, `ts`, `ct`, `size`, and `sha256` protects both metadata and content from tampering.

### 8.2 Key Rotation
To rotate keys without breaking verification of historical posts:
1. Generate a new Ed25519 keypair with a distinct `kid`.
2. Move the previous active `pk` value into `pk_prev` in `_blog.<domain>`, and set `pk` to the new public key.
3. Readers accept signatures matching either `pk` or `pk_prev`.
4. Subscribers using TOFU (Trust On First Use) key pinning **SHOULD** accept a key rotation when the new `_blog.<domain>` record lists the previously pinned key in `pk_prev`, and **MUST** display a prominent warning if `pk` changes without `pk_prev` continuity.

### 8.3 Security Boundaries (Non-Goals and Distinctions)
Implementations **MUST** clearly distinguish three independent properties:
1. **Content Integrity (`sha256`)**: Verifies that reassembled chunks match the manifest's declared digest. Hashing alone **does NOT** authenticate the publisher, because an attacker who can forge DNS responses can forge both the manifest and its chunks.
2. **Publisher Authenticity (Ed25519 + pinned keys)**: Verifies that the holder of the private key signed the manifest and content digest. When a reader pins `pk` out-of-band or via TOFU, even a compromised DNS provider or MITM resolver cannot forge signed posts undetected.
3. **DNSSEC Validation (`AD` bit)**: Indicates that the recursive resolver validated DNSSEC signatures for the zone. The `AD` bit is only trustworthy over a trusted path to a validating resolver (e.g. localhost `unbound`/`systemd-resolved`, DoT/DoH) and does not replace end-to-end Ed25519 signing.

**Privacy Notice:** Standard DNS queries are sent in cleartext to recursive resolvers and reveal queried domains and post IDs to network observers, resolvers, and authoritative DNS operators. `DNSBLOG/1` **does NOT** provide reader anonymity.

---

## 9. Mandatory Untrusted-Input Defenses

Readers **MUST** treat all DNS wire responses and decoded text as hostile:
- Enforce maximum post size (default 256 KiB), maximum chunk count (default 256), maximum parts per chunk (default 16), maximum archive pages (default 64), maximum DNS response size (default 64 KiB), maximum queries per operation (default 300), and per-query + total timeouts.
- Bound zlib decompression output to prevent decompression bombs.
- Reject DNS name compression loops and out-of-bounds/forward compression pointers.
- Strip all ANSI/VT escape sequences (CSI, OSC, DCS, APC), C0/C1 control characters, and Unicode BiDi override characters before displaying untrusted text in a terminal.

---

## 10. Test Vectors

Canonical test vectors for escaping, metadata, canonical Ed25519 signing, unordered multi-part chunk reconstruction, `_latest`, `_index`, and `_p0` are provided in [`testdata/fixtures/dnsblog1_vectors.json`](../testdata/fixtures/dnsblog1_vectors.json).
