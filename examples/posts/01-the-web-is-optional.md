---
title: "The Web Is Optional"
date: 2026-12-01T12:00:00Z
author: "Ada Lovelace"
summary: "Why plain text can live directly inside DNS TXT records."
tags: [dns, protocols, minimalism]
---

# The Web Is Optional

Every time you publish a three-kilobyte essay today, the default answer involves a web server, TLS certificate renewal, an origin host, a CDN, a build pipeline, and an application runtime.

Yet the Domain Name System already exists on every connected machine. It is globally cached, hierarchically delegated, resilient by design, and speaks a wire protocol small enough to implement from scratch in an afternoon.

## What DNSBLOG/1 Does

- Stores blog metadata at `_blog.example.org`
- Publishes immutable, SHA-256-verified post manifests and chunks under `_post._blog.example.org`
- Updates `_index._blog.example.org` and `_latest._blog.example.org` **only after** content records exist
- Optionally signs manifests with Ed25519 so readers can verify publisher authenticity

DNS is not a replacement for HTTP or a general-purpose content delivery network. It is terrible for video, large assets, and dynamic applications. For compact essays, status notes, and resilient plain-text publishing, however, DNS is already enough.

> The web is optional.
