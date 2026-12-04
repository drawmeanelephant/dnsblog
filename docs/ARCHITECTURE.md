# Architecture

`dnsblog` is compiled into a single, dependency-free Go binary with clear package boundaries separating protocol serialization, DNS transport, publishing providers, high-level blog workflows, terminal rendering, and CLI dispatch.

```text
cmd/dnsblog/main.go
        │
        ▼
internal/cli          Command dispatch, flags, dnsblog.json & key storage
   ├──► internal/blog      Reader, Publisher, TTL disk cache, subscriptions, RSS/Atom
   │       ├──► internal/protocol   DNSBLOG/1 schemas, escaping, chunking, SHA-256, Ed25519
   │       ├──► internal/dnsclient  Native RFC 1035/6891 wire codec, UDP+TCP client, TestServer
   │       └──► internal/provider   Provider interface, Cloudflare v4, BIND zonefile, Mock
   └──► internal/render    Terminal escape sanitizer, Markdown renderer, interactive reader
```

## Design Principles

1. **Zero External Dependencies**: Built exclusively on the Go standard library (`net`, `net/http`, `crypto/ed25519`, `crypto/sha256`, `compress/zlib`, `encoding/xml`, `encoding/json`). This guarantees fast reproducible builds, trivial cross-compilation (`CGO_ENABLED=0` for macOS, Linux, and Windows), and minimal supply-chain surface.
2. **Native DNS Transport**: Rather than wrapping `net.LookupTXT` (which hides TTLs, truncates/abstracts EDNS0 and TCP fallback details, and omits DNSSEC `AD` flags), `internal/dnsclient` speaks RFC 1035 and RFC 6891 directly over UDP and TCP sockets.
3. **Managed-Namespace Isolation**: `protocol.IsManagedName(name, domain)` and `provider.ValidateManagedRecord` structurally enforce that providers can only list, create, update, or delete `TXT` records at `_blog.<domain>` or `*._blog.<domain>`. Apex records (`A`, `AAAA`, `MX`, `SPF`, `DMARC`, `DKIM`, etc.) are never touched.
4. **Immutable Content, Mutable Pointers**: Post chunks and manifests are content-addressed (`<date>-<slug>-<hash8>`) and written before discovery records (`_index`, `_pN`, `_latest`). This prevents live readers from encountering half-published posts or negative-cached chunks and enables idempotent resume after interruptions.
5. **Untrusted-by-Default Reading**: Every response passes through packet bounds checks, compression-pointer loop guards, query budgets, size limits, bounded zlib decompression, SHA-256 verification, optional Ed25519 verification, and terminal escape sanitization before reaching stdout.

## Package Responsibilities

### `internal/protocol`
Pure, side-effect-free implementation of `DNSBLOG/1`:
- `escape.go`: Deterministic `%XX` escaping, `key=value;` codec, RFC 1035 255-byte character-string splitting.
- `protocol.go`: Domain and post-ID validation, namespace helpers, and encode/parse functions for `_blog`, `_latest`, `_index`, `_pN`, post manifests, and chunk parts.
- `chunk.go`: Adaptive `zlib+b64u` vs `b64u` encoding, multi-string and strict-255 chunking, unordered RRset reassembly, bounded decompression, and SHA-256 verification.
- `signing.go`: Ed25519 key generation, canonical domain-bound signing payloads, signature verification, and `pk`/`pk_prev` rotation support.
- `frontmatter.go`: Lightweight Markdown/plain-text frontmatter parser and deterministic post-ID generator.

### `internal/dnsclient`
- `wire.go`: Complete RFC 1035 + EDNS0 (RFC 6891) message encoder/decoder with strict bounds and compression-pointer validation.
- `client.go`: Native UDP client with EDNS0 (1232-byte default), `DO` bit support, automatic TCP fallback on `TC=1`, response-size caps, and typed `DNSError` (`NXDOMAIN` detection).
- `resolver.go`: Cross-platform system resolver discovery (`DNSBLOG_RESOLVER`, `/etc/resolv.conf`, and sensible fallback resolvers).
- `testserver.go`: In-process authoritative DNS server binding UDP and TCP on the same ephemeral localhost port, with fault-injection controls (RRset shuffling, UDP truncation limits, packet drops, latency, AD flag simulation, and raw malformed-packet overrides).

### `internal/provider`
- `provider.go`: Generic `Provider` interface (`ListManagedTXT`, `CreateTXT`, `UpdateTXT`, `DeleteTXT`), ordered `PublishPlan` phases, human-readable diff previews, and quota estimation.
- `cloudflare.go`: Cloudflare DNS API v4 REST client using scoped Bearer tokens, automatic zone lookup, paginated record discovery, RFC 1035 multi-string TXT quoting, and HTTP 429 retry handling.
- `zonefile.go`: BIND-compatible zone-file exporter and parser supporting multi-string TXT records and atomic updates.
- `mock.go`: In-memory provider optionally synchronized with `dnsclient.TestServer`, with configurable quota limits and fault injection for interrupted-publish tests.

### `internal/blog`
- `reader.go`: High-level reader enforcing query budgets and total timeouts, verifying SHA-256, Ed25519 signatures, stale pointers, and archive consistency (`VerifyBlog`).
- `publisher.go`: Plans minimal diffs against existing DNS state, reconstructs archive pagination directly from DNS records (zero local database required), and applies changes in strict phase order.
- `cache.go`: Local disk TTL cache (`dns-cache.json`) respecting DNS TTLs (longer caps for immutable post records, short caps for discovery pointers, never persisting negative responses).
- `feed.go`: Local subscription store with TOFU public-key pinning, concurrent feed aggregation, and local Atom 1.0 & RSS 2.0 XML generation.

### `internal/render`
- `sanitize.go`: Strips CSI, OSC (including clipboard OSC 52 and window title sequences), DCS/APC/PM, 8-bit C1 controls, C0 controls, and Unicode BiDi overrides.
- `markdown.go`: Word-wrapping ANSI Markdown terminal renderer honoring `NO_COLOR`.
- `reader_tui.go`: Portable interactive terminal reader for browsing archives and feeds across macOS, Linux, and Windows.

### `internal/cli` & `cmd/dnsblog`
- Thin entrypoint and subcommand router implementing all `dnsblog` commands, workspace initialization (`dnsblog.json`), `0600` private key management, and destructive-change confirmation prompts.
