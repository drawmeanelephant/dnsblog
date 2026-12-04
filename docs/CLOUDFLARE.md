# Cloudflare DNS Setup Guide

`dnsblog` uses the standard **Cloudflare DNS API v4** to publish `TXT` records under `_blog.<yourdomain>`.

- **No Cloudflare Workers, Pages, KV, R2, or proprietary runtime is used.**
- **Reading a blog never requires a Cloudflare account or API token.**
- **Unrelated DNS records (`A`, `AAAA`, `MX`, `SPF`, `DMARC`, `DKIM`, etc.) are never modified or deleted.**

---

## 1. Create a Scoped API Token

Never use your Cloudflare Global API Key. Create a least-privilege API token scoped to DNS editing on a single zone:

1. Sign in to the Cloudflare Dashboard and open **My Profile -> API Tokens**.
2. Click **Create Token**, then choose **Create Custom Token**.
3. Configure permissions:
   - **Permissions:** `Zone` -> `DNS` -> `Edit`
   - **Zone Resources:** `Include` -> `Specific zone` -> select your blog domain (e.g. `example.org`)
4. Optionally restrict client IP addresses or set a token expiration date.
5. Click **Continue to summary** -> **Create Token** and copy the token value.

---

## 2. Provide Credentials Safely

### Option A: Environment Variable (Recommended for CI and shells)

```bash
export CLOUDFLARE_API_TOKEN="your-scoped-token"
# Optional: skip automatic zone lookup if your token lacks Zone:Read
export CLOUDFLARE_ZONE_ID="your-32-char-zone-id"
```

> **Note:** If your token only has `Zone:DNS:Edit` without `Zone:Read`, automatic zone discovery (`GET /zones?name=...`) may fail with HTTP 403. In that case, set `CLOUDFLARE_ZONE_ID` (visible on your domain's Overview page in the Cloudflare Dashboard) or store `"zone_id"` in `dnsblog.json`.

### Option B: User-Only Token File

Store the token in your OS config directory with strict `0600` permissions:

- **macOS:** `~/Library/Application Support/dnsblog/cloudflare.token`
- **Linux:** `~/.config/dnsblog/cloudflare.token`
- **Windows:** `%AppData%\dnsblog\cloudflare.token`

```bash
mkdir -p ~/.config/dnsblog && chmod 700 ~/.config/dnsblog
printf '%s\n' 'your-scoped-token' > ~/.config/dnsblog/cloudflare.token
chmod 600 ~/.config/dnsblog/cloudflare.token
```

Never commit API tokens or `.dnsblog/signing.key.json` to version control.

---

## 3. Initialize and Publish

```bash
# 1. Initialize a blog workspace with an Ed25519 signing key
dnsblog init \
  --domain example.org \
  --title "Packet Dispatch" \
  --desc "Notes published over DNS." \
  --author "Your Name" \
  --provider cloudflare \
  --sign

# 2. Verify environment, DNS reachability, and token presence
dnsblog doctor

# 3. Preview exact DNS changes and record quota before touching Cloudflare
dnsblog publish --dry-run examples/posts/01-the-web-is-optional.md

# 4. Publish to Cloudflare DNS
dnsblog publish examples/posts/01-the-web-is-optional.md

# 5. Verify live DNS records end-to-end
dnsblog verify example.org
dnsblog read example.org
```

---

## 4. TXT Record Formatting and Quota Planning

### Multi-String TXT Records
Cloudflare supports TXT records up to 2048 bytes when split into RFC 1035 quoted character-strings of ≤255 bytes (`"part1" "part2" ...`). By default, `dnsblog` compresses posts with zlib (when smaller) and packs ~900 bytes per chunk TXT record, keeping each DNS response well within a 1232-byte EDNS0 UDP packet while cutting DNS record count by 5–8× compared to naive 255-byte chunking.

### Record Quota Estimates
- A typical 2–4 KiB Markdown post uses **2–4 immutable DNS records** (1–3 chunk records + 1 manifest record).
- Blog-wide discovery uses **4+ mutable records** (`_blog`, `_latest`, `_index`, and 1 archive page record `_pN` per ~8 posts).
- Cloudflare Free plans typically allow 200–1,000 DNS records per zone (Enterprise plans allow more). `dnsblog publish --dry-run` calculates your current zone record count and projected post-publish total before making changes.

---

## 5. Safe Cleanup and Recovery

- **Interrupted Publish:** Because `dnsblog` publishes chunks and manifests *before* updating `_index` and `_latest`, an interrupted publish leaves readers on the previous consistent state. Simply re-run `dnsblog publish <file>` — already-uploaded records are detected and skipped automatically.
- **Destructive Changes:** If a publish plan includes record deletions (such as `--prune` removing obsolete archive pages), `dnsblog` prompts for explicit `yes` confirmation unless `--yes` is passed.
- **Migrating Away from Cloudflare:** Because `DNSBLOG/1` is provider-independent, you can export your entire zone with `dnsblog records` or `--provider zonefile` and serve the identical blog from BIND, NSD, Knot DNS, PowerDNS, or any other standard authoritative DNS server.
