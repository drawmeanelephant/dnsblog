---
title: "Unicode, Chunking, and Unordered RRsets"
date: 2026-12-03T18:00:00Z
author: "Ada Lovelace"
summary: "How DNSBLOG/1 handles UTF-8, emoji, 255-byte TXT limits, and EDNS0."
tags: [dns, utf-8, engineering]
---

# Unicode, Chunking, and Unordered RRsets 🌍

DNS `TXT` records have two quirks that trip up naive implementations:

1. Each `<character-string>` inside a single `TXT` record is limited to **255 octets**.
2. Multiple `TXT` records sharing the same owner name form an **unordered RRset**.

`DNSBLOG/1` solves both cleanly:

- Post bodies are compressed with `zlib` (when smaller), Base64URL-encoded, and packed into ~900-byte multi-string `TXT` records that fit inside a single 1232-byte EDNS0 UDP response.
- Each chunk record carries an explicit part header (`p=0/1`, or `p=0/4..3/4` in strict 255-byte mode) so readers reassemble chunks deterministically regardless of RRset order.
- Full UTF-8 text — including accented characters like *café*, CJK text like 東京, and emoji like 📡☕🚀 — round-trips byte-for-byte with SHA-256 verification.

```bash
dnsblog read example.org
dnsblog verify example.org
```
