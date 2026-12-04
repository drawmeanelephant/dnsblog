# dnsblog

**The web is optional.**

[![CI](https://github.com/drawmeanelephant/dnsblog/actions/workflows/ci.yml/badge.svg)](https://github.com/drawmeanelephant/dnsblog/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/drawmeanelephant/dnsblog)](https://goreportcard.com/report/github.com/drawmeanelephant/dnsblog)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/drawmeanelephant/dnsblog)](https://github.com/drawmeanelephant/dnsblog/releases)

`dnsblog` is an open-source, decentralized text publishing protocol (`DNSBLOG/1`) and zero-dependency Go CLI that lets you publish, read, verify, subscribe to, and export plain-text and Markdown blogs **entirely through DNS TXT records** — without HTTP servers, web hosting, databases, centralized platforms, or proprietary runtimes.

---

## Why Publish Over DNS?

DNS is already deployed on every connected computer, globally replicated, aggressively cached, and governed by open standards. With `dnsblog`, owning a domain name is sufficient to publish essays, notes, or technical updates that anyone can fetch using standard DNS queries.

To be clear about trade-offs: **DNS is not a superior general-purpose content delivery system.** It is a poor fit for images, video, high-frequency dynamic sites, or megabyte payloads. `dnsblog` embraces DNS's constraints — compact plain text and Markdown, immutable content-addressed chunks, strict size budgets, and verifiable integrity — for situations where simplicity, durability, and zero server maintenance matter more than rich media.

---

## Features

- **Single portable binary** in pure Go with **zero external dependencies** (macOS, Linux, Windows).
- **Native DNS transport**: RFC 1035 + EDNS0 (RFC 6891) TXT queries over UDP with automatic TCP fallback on truncation (`TC=1`).
- **Efficient DNSBLOG/1 chunking**: Adaptive `zlib` compression + unpadded Base64URL packed into multi-string TXT records (~900 bytes per record, fitting in a 1232-byte EDNS0 UDP packet), plus strict 255-byte multi-RR mode for restrictive DNS hosts.
- **Safe publishing semantics**: Immutable post chunks and manifests are written *before* mutable discovery pointers (`_index`, `_pN`, `_latest`), with diff preview, quota estimation, idempotent resume, and strict `_blog.<domain>` namespace isolation.
- **Provider-independent publishing**:
  1. **Cloudflare DNS API v4** (scoped API tokens only; no Workers, Pages, KV, or R2).
  2. **BIND-compatible zone-file export** (works with BIND, NSD, Knot, PowerDNS, etc.).
  3. **Local mock provider** (paired with an in-process authoritative DNS server for testing).
- **Reading requires no account or API token**: Read, verify, follow, cache locally, browse in an interactive terminal reader, or generate **local Atom 1.0 and RSS 2.0 feeds** directly from DNS without running any HTTP server.
- **Defense-in-depth security**: Untrusted-input limits (size, chunk count, query count, response size, decompression bomb guard, timeouts), terminal escape-sequence sanitization, optional **Ed25519 post signing** with key rotation (`pk` / `pk_prev`) and TOFU pinning, and DNSSEC `AD`-bit reporting.

---

## Quick Start

### Install

```bash
# With Go 1.21+ installed:
go install github.com/drawmeanelephant/dnsblog/cmd/dnsblog@latest

# Or grab a prebuilt binary for macOS/Linux/Windows from Releases:
# https://github.com/drawmeanelephant/dnsblog/releases
```

### Build from Source

```bash
git clone https://github.com/drawmeanelephant/dnsblog.git
cd dnsblog
go build -o dnsblog ./cmd/dnsblog
# or
make build
```

### Read a Blog (No Account or Token Required)

```bash
# Read the latest post from a domain
dnsblog read example.org

# Inspect the latest pointer or browse the full archive
dnsblog latest example.org
dnsblog archive example.org

# Open the interactive terminal reader
dnsblog archive -i example.org

# Audit protocol validity, SHA-256 digests, signatures, and pointer consistency
dnsblog verify example.org

# Follow blogs and generate a local Atom or RSS feed (no HTTP server needed)
dnsblog follow example.org
dnsblog feed
dnsblog feed --format atom --out feed.atom
dnsblog feed --format rss  --out feed.rss

# Export an entire DNS blog to local Markdown files
dnsblog export example.org --format markdown --out ./backup
```

### Publish a Blog

```bash
# 1. Initialize a workspace with an Ed25519 signing key
dnsblog init \
  --domain example.org \
  --title "Packet Dispatch" \
  --desc "The web is optional." \
  --author "Ada Lovelace" \
  --provider cloudflare \
  --sign

# 2. Inspect generated DNS TXT records locally (BIND zone format)
dnsblog records --include-discovery examples/posts/01-the-web-is-optional.md

# 3. Preview exact DNS changes and quota estimate before publishing
export CLOUDFLARE_API_TOKEN="your-scoped-dns-edit-token"
dnsblog publish --dry-run examples/posts/01-the-web-is-optional.md

# 4. Publish safely (chunks -> manifest -> metadata -> index -> latest)
dnsblog publish examples/posts/01-the-web-is-optional.md

# Or publish to a standalone BIND-compatible zone file (no Cloudflare needed)
dnsblog publish --provider zonefile --zonefile example.org.zone examples/posts/01-the-web-is-optional.md
```

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `dnsblog init` | Initialize `dnsblog.json` and optionally generate an Ed25519 signing key (`--sign`) |
| `dnsblog publish <file>` | Publish a Markdown/text post in safe order with change preview and quota check |
| `dnsblog publish --dry-run <file>` | Preview planned DNS changes and quota usage without modifying DNS |
| `dnsblog records <file>` | Emit DNS TXT records for a post (`--format zone\|json\|table`) without publishing |
| `dnsblog read <domain> [post-id]` | Fetch, reconstruct, verify, and render a post (defaults to latest) |
| `dnsblog latest <domain>` | Show `_latest._blog.<domain>` metadata (or `--read` for full post) |
| `dnsblog archive <domain>` | List paginated archive entries (`-i` opens interactive terminal reader) |
| `dnsblog follow <domain>` | Subscribe to a blog locally and pin its Ed25519 key (TOFU) |
| `dnsblog unfollow <domain>` | Remove a local subscription |
| `dnsblog feed` | Aggregate followed blogs chronologically (`--format text\|json\|atom\|rss`, `-i`) |
| `dnsblog verify <domain>` | Verify `_blog`, `_latest`, `_index`, all manifests, chunks, SHA-256, and signatures |
| `dnsblog export <domain>` | Export a DNS blog to local `markdown`, `json`, `atom`, or `rss` |
| `dnsblog key <show\|rotate>` | Inspect or rotate Ed25519 keys (`pk` -> `pk_prev`) |
| `dnsblog doctor` | Diagnose system resolvers, UDP/TCP DNS reachability, config, key permissions, and token status |

---

## DNSBLOG/1 Namespace Overview

All records live strictly under `_blog.<domain>`:

```text
_blog.example.org                              Blog metadata, version, optional Ed25519 pk/pk_prev
_latest._blog.example.org                      Pointer to latest post ID, timestamp, title, SHA-256
_index._blog.example.org                       Archive root (page count, total count, sequence)
_p0._index._blog.example.org                   Paginated reverse-chronological archive entries
<post-id>._post._blog.example.org              Immutable post manifest (size, chunks, SHA-256, sig)
c0.<post-id>._post._blog.example.org           Immutable post content chunks (c0, c1, ...)
```

See the full, standalone **[DNSBLOG/1 Protocol Specification](docs/PROTOCOL.md)** and canonical test vectors in [`testdata/fixtures/dnsblog1_vectors.json`](testdata/fixtures/dnsblog1_vectors.json) to implement compatible clients in any language.

---

## Security and Privacy

`dnsblog` treats all DNS responses as untrusted and separates three distinct security properties:

1. **Content Integrity (SHA-256)**: Every reconstructed post is verified against the manifest's `sha256`. Hashing confirms intact reassembly; **hashing alone does not authenticate the publisher.**
2. **Publisher Authenticity (Ed25519 + TOFU)**: Signed manifests bind `domain`, `id`, `ts`, `title`, `author`, `ct`, `size`, and `sha256` with Ed25519. Subscriptions pin the blog's public key on first follow and warn loudly on unexpected key changes lacking `pk_prev` continuity.
3. **DNSSEC Validation (`AD` bit)**: `dnsblog` reports whether your validating resolver set the `AD` bit, which is only meaningful over a trusted path to a validating resolver and is independent of end-to-end Ed25519 signatures.

**Privacy:** Standard DNS queries are not anonymous — recursive resolvers, network observers, and authoritative DNS operators can see which domains and post IDs you query. `dnsblog` includes zero telemetry, tracking, advertising, accounts, or centralized discovery.

---

## Documentation and Examples

- [Protocol Specification (`DNSBLOG/1`)](docs/PROTOCOL.md)
- [Architecture Overview](docs/ARCHITECTURE.md)
- [Cloudflare DNS Setup Guide](docs/CLOUDFLARE.md)
- [Example Posts](examples/posts/)
- [Example BIND Zone File](examples/zones/example.org.zone)
- [Protocol Test Fixtures](testdata/fixtures/dnsblog1_vectors.json)

---

## Development and Testing

```bash
make vet
make race    # runs unit, fixture, local DNS server, Cloudflare mock, and CLI E2E tests with -race
make cross   # cross-compiles static binaries for macOS, Linux, and Windows
```

---

## License

[MIT](LICENSE)
