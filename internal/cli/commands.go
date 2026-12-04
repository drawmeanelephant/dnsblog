package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/drawmeanelephant/dnsblog/internal/blog"
	"github.com/drawmeanelephant/dnsblog/internal/dnsclient"
	"github.com/drawmeanelephant/dnsblog/internal/protocol"
	"github.com/drawmeanelephant/dnsblog/internal/provider"
	"github.com/drawmeanelephant/dnsblog/internal/render"
)

func (a *App) cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	domain := fs.String("domain", "", "Blog domain name (e.g. example.org)")
	title := fs.String("title", "", "Blog title")
	desc := fs.String("desc", "", "Short blog description")
	author := fs.String("author", "", "Default author name")
	lang := fs.String("lang", "en", "BCP-47 language code")
	prov := fs.String("provider", "cloudflare", "Publishing provider (cloudflare or zonefile)")
	zonefile := fs.String("zonefile", "", "Zone file path when using zonefile provider")
	sign := fs.Bool("sign", false, "Generate an Ed25519 signing keypair")
	dir := fs.String("dir", ".", "Workspace directory")
	force := fs.Bool("force", false, "Overwrite existing dnsblog.json")

	reordered := reorderArgs(args, map[string]bool{
		"domain": true, "title": true, "desc": true, "author": true,
		"lang": true, "provider": true, "zonefile": true, "dir": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if *domain == "" && fs.NArg() > 0 {
		*domain = fs.Arg(0)
	}
	if *domain == "" {
		return fmt.Errorf("--domain is required (example: dnsblog init --domain example.org --title \"My DNS Blog\")")
	}
	normDomain, err := protocol.NormalizeDomain(*domain)
	if err != nil {
		return err
	}
	if *title == "" {
		*title = normDomain
	}

	cfgPath := filepath.Join(*dir, DefaultConfigFile)
	if !*force {
		if _, err := os.Stat(cfgPath); err == nil {
			return fmt.Errorf("%s already exists (use --force to overwrite)", cfgPath)
		}
	}

	cfg := ProjectConfig{
		Domain:       normDomain,
		Title:        *title,
		Description:  *desc,
		Author:       *author,
		Lang:         *lang,
		Provider:     strings.ToLower(*prov),
		ZonefilePath: *zonefile,
		TTLImmutable: protocol.DefaultTTLImmutable,
		TTLMutable:   protocol.DefaultTTLMutable,
		MaxChunkData: protocol.DefaultChunkDataSize,
	}

	if *sign {
		kp, err := protocol.GenerateKeyPair("")
		if err != nil {
			return err
		}
		keyRel := filepath.Join(".dnsblog", "signing.key.json")
		keyFull := filepath.Join(*dir, keyRel)
		if err := SaveKeyPair(keyFull, kp); err != nil {
			return fmt.Errorf("save signing key: %w", err)
		}
		cfg.SigningKeyPath = keyRel
		cfg.PublicKey = protocol.FormatPublicKeyField(kp.KeyID, kp.PublicKey)
		fmt.Fprintf(a.Stdout, "Generated Ed25519 signing key (%s) at %s (mode 0600)\n", kp.KeyID, keyFull)
		fmt.Fprintf(a.Stdout, "Keep %s private and add .dnsblog/ to .gitignore.\n", keyRel)
	}

	if err := SaveProjectConfig(cfgPath, cfg); err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Initialized dnsblog workspace at %s\n", cfgPath)
	fmt.Fprintf(a.Stdout, "  Domain:   %s\n  Namespace: _blog.%s\n  Provider: %s\n", cfg.Domain, cfg.Domain, cfg.Provider)
	return nil
}

func (a *App) cmdPublish(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("publish", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	cfgPath := fs.String("config", DefaultConfigFile, "Path to dnsblog.json")
	domainFlag := fs.String("domain", "", "Override blog domain")
	provFlag := fs.String("provider", "", "Override provider (cloudflare, zonefile)")
	zonefileFlag := fs.String("zonefile", "", "Output zone file path (for zonefile provider)")
	zoneIDFlag := fs.String("zone-id", "", "Cloudflare zone ID override")
	dryRun := fs.Bool("dry-run", false, "Preview DNS record changes and quota without publishing")
	yes := fs.Bool("yes", false, "Confirm destructive DNS operations without prompting")
	maxTXT := fs.Int("max-txt-bytes", 0, "Maximum bytes per individual TXT record (e.g. 255 for strict-255 mode)")
	chunkSize := fs.Int("chunk-size", 0, "Maximum base64url bytes per chunk owner name")
	noCompress := fs.Bool("no-compress", false, "Disable zlib compression")
	noSign := fs.Bool("no-sign", false, "Skip Ed25519 signing even if configured")
	prune := fs.Bool("prune", false, "Delete obsolete archive pages after publishing")

	reordered := reorderArgs(args, map[string]bool{
		"config": true, "domain": true, "provider": true, "zonefile": true,
		"zone-id": true, "max-txt-bytes": true, "chunk-size": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: dnsblog publish [options] <file>")
	}
	postPath := fs.Arg(0)

	raw, err := os.ReadFile(postPath)
	if err != nil {
		return fmt.Errorf("read post %s: %w", postPath, err)
	}
	doc, err := protocol.ParsePostFile(raw, postPath)
	if err != nil {
		return fmt.Errorf("parse post %s: %w", postPath, err)
	}

	cfg, err := LoadProjectConfig(*cfgPath)
	if err != nil {
		if !os.IsNotExist(err) || *domainFlag == "" {
			return fmt.Errorf("load config %s: %w (run 'dnsblog init' first)", *cfgPath, err)
		}
		cfg = ProjectConfig{Domain: *domainFlag, Title: *domainFlag}
	}
	if *domainFlag != "" {
		cfg.Domain = *domainFlag
	}
	if cfg.Domain == "" {
		return fmt.Errorf("blog domain not configured")
	}

	opts := a.buildPublishOptions(cfg, filepath.Dir(*cfgPath), *chunkSize, *maxTXT, *noCompress, *noSign, *prune)
	if !*noSign && cfg.SigningKeyPath != "" {
		kp, err := loadConfigKey(cfg, filepath.Dir(*cfgPath))
		if err != nil {
			return err
		}
		opts.SigningKey = &kp
	}

	prov, err := a.resolveProvider(*provFlag, cfg, *zonefileFlag, *zoneIDFlag)
	if err != nil {
		return err
	}

	pub := blog.NewPublisher(prov)
	plan, built, err := pub.PlanPublish(ctx, doc, opts)
	if err != nil {
		return err
	}

	fmt.Fprintf(a.Stdout, "Post: %s (%s)\n", built.Manifest.Title, built.PostID)
	fmt.Fprintf(a.Stdout, "Body: %d bytes -> %d bytes (%s), %d chunk(s), SHA-256 %s\n",
		built.Encoded.Size, built.Encoded.CompressedSize, built.Encoded.Encoding, len(built.Encoded.Chunks), built.Encoded.SHA256[:16])
	if built.Manifest.Signature != "" {
		fmt.Fprintf(a.Stdout, "Signature: Ed25519 key %s\n", built.Manifest.KeyID)
	}
	fmt.Fprintln(a.Stdout)
	fmt.Fprint(a.Stdout, plan.FormatPreview())

	if *dryRun {
		fmt.Fprintln(a.Stdout, "\nDry run complete. No DNS records were modified.")
		return nil
	}
	if plan.Quota.ExceedsQuota {
		return fmt.Errorf("aborting: projected DNS records (%d) exceed provider quota (%d)", plan.Quota.ProjectedTotal, plan.Quota.MaxRecords)
	}
	if len(plan.Changes) == 0 {
		return nil
	}

	if plan.DestructiveCount > 0 && !*yes {
		fmt.Fprintf(a.Stdout, "\nThis plan will delete %d DNS record(s). Type 'yes' to confirm: ", plan.DestructiveCount)
		scanner := bufio.NewScanner(a.Stdin)
		if !scanner.Scan() || strings.ToLower(strings.TrimSpace(scanner.Text())) != "yes" {
			return fmt.Errorf("aborted destructive publish operation")
		}
	}

	if err := pub.ApplyPlan(ctx, plan); err != nil {
		return fmt.Errorf("publish failed (re-running 'dnsblog publish' will safely resume): %w", err)
	}

	fmt.Fprintf(a.Stdout, "\nPublished %s to %s (%d DNS record change(s) applied).\n",
		built.PostID, built.Domain, len(plan.Changes))
	fmt.Fprintf(a.Stdout, "Read with: dnsblog read %s %s\n", built.Domain, built.PostID)
	return nil
}

func (a *App) buildPublishOptions(cfg ProjectConfig, baseDir string, chunkSize, maxTXT int, noCompress, _ bool, prune bool) blog.PublishOptions {
	_ = baseDir
	compression := protocol.CompressAuto
	if noCompress {
		compression = protocol.CompressNone
	}
	cs := chunkSize
	if cs <= 0 {
		cs = cfg.MaxChunkData
	}
	mt := maxTXT
	if mt <= 0 {
		mt = cfg.MaxTXTBytes
	}
	return blog.PublishOptions{
		Domain:   cfg.Domain,
		BlogMeta: cfg.BlogMeta(),
		ChunkOptions: protocol.ChunkOptions{
			MaxChunkDataSize: cs,
			MaxTXTBytes:      mt,
			Compression:      compression,
		},
		TTLImmutable:    cfg.TTLImmutable,
		TTLMutable:      cfg.TTLMutable,
		ArchivePageSize: cfg.ArchivePageSize,
		PruneStalePages: prune,
	}
}

func loadConfigKey(cfg ProjectConfig, baseDir string) (protocol.KeyPair, error) {
	path := cfg.SigningKeyPath
	if !filepath.IsAbs(path) {
		path = filepath.Join(baseDir, path)
	}
	kp, err := LoadKeyPair(path)
	if err != nil {
		return protocol.KeyPair{}, fmt.Errorf("load signing key %s: %w", path, err)
	}
	return kp, nil
}

func (a *App) cmdRecords(args []string) error {
	fs := flag.NewFlagSet("records", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	cfgPath := fs.String("config", DefaultConfigFile, "Path to dnsblog.json")
	domainFlag := fs.String("domain", "", "Blog domain name")
	format := fs.String("format", "zone", "Output format: zone, json, table")
	maxTXT := fs.Int("max-txt-bytes", 0, "Max bytes per individual TXT record")
	chunkSize := fs.Int("chunk-size", 0, "Max base64url bytes per chunk")
	noCompress := fs.Bool("no-compress", false, "Disable zlib compression")
	noSign := fs.Bool("no-sign", false, "Do not sign manifest")
	includeDiscovery := fs.Bool("include-discovery", false, "Include _blog, _index, _p0, and _latest records for standalone zone generation")

	reordered := reorderArgs(args, map[string]bool{
		"config": true, "domain": true, "format": true, "max-txt-bytes": true, "chunk-size": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: dnsblog records [options] <file>")
	}
	postPath := fs.Arg(0)

	raw, err := os.ReadFile(postPath)
	if err != nil {
		return err
	}
	doc, err := protocol.ParsePostFile(raw, postPath)
	if err != nil {
		return err
	}

	cfg, err := LoadProjectConfig(*cfgPath)
	if err != nil {
		cfg = ProjectConfig{Domain: "example.org", Title: "Example DNS Blog"}
	}
	if *domainFlag != "" {
		cfg.Domain = *domainFlag
	}
	opts := a.buildPublishOptions(cfg, filepath.Dir(*cfgPath), *chunkSize, *maxTXT, *noCompress, *noSign, false)
	if !*noSign && cfg.SigningKeyPath != "" {
		if kp, kerr := loadConfigKey(cfg, filepath.Dir(*cfgPath)); kerr == nil {
			opts.SigningKey = &kp
		}
	}

	built, err := blog.BuildPostRecords(doc, opts)
	if err != nil {
		return err
	}

	records := append([]provider.Record(nil), built.Records...)
	if *includeDiscovery {
		meta := opts.BlogMeta
		if meta.Version == "" {
			meta.Version = protocol.ProtocolVersion
		}
		if meta.Title == "" {
			meta.Title = built.Domain
		}
		ttlMut := opts.TTLMutable
		if ttlMut == 0 {
			ttlMut = protocol.DefaultTTLMutable
		}
		page := protocol.ArchivePage{
			Version: protocol.ProtocolVersion,
			Page:    0,
			Seq:     1,
			Entries: []protocol.ArchiveEntry{{ID: built.PostID, Timestamp: built.Manifest.Timestamp, Title: built.Manifest.Title}},
		}
		idx := protocol.ArchiveIndex{
			Version: protocol.ProtocolVersion,
			Pages:   1,
			Total:   1,
			Seq:     1,
			Updated: built.Manifest.Timestamp,
		}
		latest := protocol.LatestPointer{
			Version:   protocol.ProtocolVersion,
			ID:        built.PostID,
			Timestamp: built.Manifest.Timestamp,
			Title:     built.Manifest.Title,
			SHA256:    built.Manifest.SHA256,
			Seq:       1,
		}
		records = append([]provider.Record{
			{Name: protocol.BlogRecordName(built.Domain), Type: "TXT", TTL: ttlMut, Value: meta.Encode()},
			{Name: protocol.LatestRecordName(built.Domain), Type: "TXT", TTL: ttlMut, Value: latest.Encode()},
			{Name: protocol.IndexRecordName(built.Domain), Type: "TXT", TTL: ttlMut, Value: idx.Encode()},
			{Name: protocol.IndexPageRecordName(built.Domain, 0), Type: "TXT", TTL: ttlMut, Value: page.Encode()},
		}, records...)
	}

	switch strings.ToLower(*format) {
	case "zone":
		fmt.Fprint(a.Stdout, provider.FormatZoneFile(built.Domain, records))
	case "json":
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(records)
	case "table":
		for _, r := range records {
			fmt.Fprintf(a.Stdout, "%-58s TTL=%-6d (%4dB) %s\n", r.Name, r.TTL, len(r.Value), r.Value)
		}
	default:
		return fmt.Errorf("unknown format %q (supported: zone, json, table)", *format)
	}
	return nil
}

func (a *App) cmdRead(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("read", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var rf readerFlags
	fs.StringVar(&rf.resolver, "resolver", "", "DNS resolver address (host[:port])")
	fs.BoolVar(&rf.forceTCP, "tcp", false, "Force TCP transport for DNS queries")
	fs.BoolVar(&rf.noCache, "no-cache", false, "Bypass local DNS cache")
	fs.DurationVar(&rf.timeout, "timeout", dnsclient.DefaultTimeout, "Per-query DNS timeout")
	fs.IntVar(&rf.maxSize, "max-size", protocol.DefaultMaxPostSize, "Maximum post size in bytes")
	fs.IntVar(&rf.maxChunks, "max-chunks", protocol.DefaultMaxChunks, "Maximum chunk count")
	rawOut := fs.Bool("raw", false, "Print sanitized raw post body without header/formatting")
	jsonOut := fs.Bool("json", false, "Output structured JSON")
	noColor := fs.Bool("no-color", false, "Disable ANSI color output")
	width := fs.Int("width", 80, "Terminal wrap width")

	reordered := reorderArgs(args, map[string]bool{
		"resolver": true, "timeout": true, "max-size": true, "max-chunks": true, "width": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() < 1 || fs.NArg() > 2 {
		return fmt.Errorf("usage: dnsblog read [options] <domain> [post-id]")
	}
	domain := fs.Arg(0)
	postID := ""
	if fs.NArg() == 2 {
		postID = fs.Arg(1)
	}

	reader, cached, _ := a.buildReader(rf)
	post, err := reader.ReadPost(ctx, domain, postID)
	if cached != nil {
		_ = cached.Save()
	}
	if err != nil {
		return err
	}

	if *jsonOut {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(post)
	}
	if *rawOut {
		fmt.Fprint(a.Stdout, render.SanitizeTerminal(post.Body))
		return nil
	}

	color := shouldUseColor(*noColor, a.Stdout)
	a.printPost(post, render.Options{Width: *width, Color: color})
	return nil
}

func (a *App) printPost(post blog.PostResult, opts render.Options) {
	fmt.Fprintf(a.Stdout, "Title:     %s\n", render.SanitizeSingleLine(post.Manifest.Title))
	fmt.Fprintf(a.Stdout, "Domain:    %s | Post: %s\n", render.SanitizeSingleLine(post.Domain), render.SanitizeSingleLine(post.Manifest.ID))
	metaLine := fmt.Sprintf("Published: %s", post.Manifest.Timestamp.UTC().Format(time.RFC3339))
	if post.Manifest.Author != "" {
		metaLine = fmt.Sprintf("Author:    %s | %s", render.SanitizeSingleLine(post.Manifest.Author), metaLine)
	}
	fmt.Fprintln(a.Stdout, metaLine)
	if len(post.Manifest.Tags) > 0 {
		cleanTags := make([]string, len(post.Manifest.Tags))
		for i, t := range post.Manifest.Tags {
			cleanTags[i] = render.SanitizeSingleLine(t)
		}
		fmt.Fprintf(a.Stdout, "Tags:      %s\n", strings.Join(cleanTags, ", "))
	}
	transport := "UDP"
	if post.UsedTCP {
		transport = "UDP+TCP"
	}
	adStr := "no"
	if post.AuthenticatedData {
		adStr = "yes"
	}
	fmt.Fprintf(a.Stdout, "Verified:  SHA-256 OK (%s) | Sig: %s | DNSSEC AD: %s | %s (%d queries)\n",
		post.Manifest.SHA256[:12], post.Signature.State, adStr, transport, post.QueriesUsed)
	for _, w := range post.Warnings {
		fmt.Fprintf(a.Stdout, "Warning:   %s\n", render.SanitizeSingleLine(w))
	}
	fmt.Fprintln(a.Stdout, strings.Repeat("─", 72))
	if post.Manifest.ContentType == protocol.ContentTypePlain {
		fmt.Fprint(a.Stdout, render.SanitizeTerminal(post.Body))
	} else {
		fmt.Fprint(a.Stdout, render.Markdown(post.Body, opts))
	}
}

func (a *App) cmdLatest(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("latest", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var rf readerFlags
	fs.StringVar(&rf.resolver, "resolver", "", "DNS resolver address")
	fs.BoolVar(&rf.forceTCP, "tcp", false, "Force TCP transport")
	fs.BoolVar(&rf.noCache, "no-cache", false, "Bypass local DNS cache")
	fs.DurationVar(&rf.timeout, "timeout", dnsclient.DefaultTimeout, "Per-query DNS timeout")
	jsonOut := fs.Bool("json", false, "Output structured JSON")
	readBody := fs.Bool("read", false, "Also fetch and render the full post")
	noColor := fs.Bool("no-color", false, "Disable ANSI colors")

	reordered := reorderArgs(args, map[string]bool{"resolver": true, "timeout": true})
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: dnsblog latest [options] <domain>")
	}
	domain := fs.Arg(0)

	reader, cached, _ := a.buildReader(rf)
	if *readBody {
		post, err := reader.ReadPost(ctx, domain, "")
		if cached != nil {
			_ = cached.Save()
		}
		if err != nil {
			return err
		}
		if *jsonOut {
			enc := json.NewEncoder(a.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(post)
		}
		a.printPost(post, render.Options{Width: 80, Color: shouldUseColor(*noColor, a.Stdout)})
		return nil
	}

	latest, err := reader.GetLatest(ctx, domain)
	if cached != nil {
		_ = cached.Save()
	}
	if err != nil {
		return err
	}
	if *jsonOut {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(latest)
	}
	fmt.Fprintf(a.Stdout, "Domain:    %s\n", render.SanitizeSingleLine(latest.Domain))
	fmt.Fprintf(a.Stdout, "Post ID:   %s\n", render.SanitizeSingleLine(latest.Latest.ID))
	fmt.Fprintf(a.Stdout, "Title:     %s\n", render.SanitizeSingleLine(latest.Latest.Title))
	fmt.Fprintf(a.Stdout, "Published: %s\n", latest.Latest.Timestamp.UTC().Format(time.RFC3339))
	fmt.Fprintf(a.Stdout, "SHA-256:   %s\n", latest.Latest.SHA256)
	fmt.Fprintf(a.Stdout, "Sequence:  %d (TTL %ds)\n", latest.Latest.Seq, latest.TTL)
	fmt.Fprintf(a.Stdout, "\nRead full post: dnsblog read %s %s\n", latest.Domain, latest.Latest.ID)
	return nil
}

func (a *App) cmdArchive(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("archive", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var rf readerFlags
	fs.StringVar(&rf.resolver, "resolver", "", "DNS resolver address")
	fs.BoolVar(&rf.forceTCP, "tcp", false, "Force TCP transport")
	fs.BoolVar(&rf.noCache, "no-cache", false, "Bypass local DNS cache")
	fs.DurationVar(&rf.timeout, "timeout", dnsclient.DefaultTimeout, "Per-query DNS timeout")
	jsonOut := fs.Bool("json", false, "Output structured JSON")
	limit := fs.Int("limit", 0, "Maximum entries to display (0 = all)")
	interactive := fs.Bool("interactive", false, "Open interactive terminal reader")
	interactiveShort := fs.Bool("i", false, "Open interactive terminal reader")
	noColor := fs.Bool("no-color", false, "Disable ANSI colors")

	reordered := reorderArgs(args, map[string]bool{"resolver": true, "timeout": true, "limit": true})
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: dnsblog archive [options] <domain>")
	}
	domain := fs.Arg(0)

	reader, cached, _ := a.buildReader(rf)
	arch, err := reader.GetArchive(ctx, domain)
	if cached != nil {
		_ = cached.Save()
	}
	if err != nil {
		return err
	}

	entries := arch.Entries
	if *limit > 0 && len(entries) > *limit {
		entries = entries[:*limit]
	}

	if *interactive || *interactiveShort {
		tuiEntries := make([]render.ReaderEntry, len(entries))
		for i, e := range entries {
			tuiEntries[i] = render.ReaderEntry{
				Domain:    arch.Domain,
				PostID:    e.ID,
				Title:     e.Title,
				Timestamp: e.Timestamp.UTC().Format("2006-01-02"),
			}
		}
		return render.RunInteractiveReader(ctx, a.Stdin, a.Stdout, "Archive: "+arch.Domain, tuiEntries, func(c context.Context, d, id string) (render.RenderedPost, error) {
			p, err := reader.ReadPost(c, d, id)
			if cached != nil {
				_ = cached.Save()
			}
			if err != nil {
				return render.RenderedPost{}, err
			}
			return toRenderedPost(p), nil
		}, render.Options{Width: 80, Color: shouldUseColor(*noColor, a.Stdout)})
	}

	if *jsonOut {
		arch.Entries = entries
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(arch)
	}

	fmt.Fprintf(a.Stdout, "Archive for %s (%d post(s), %d page(s), seq %d)\n",
		render.SanitizeSingleLine(arch.Domain), len(arch.Entries), arch.Index.Pages, arch.Index.Seq)
	for _, w := range arch.Warnings {
		fmt.Fprintf(a.Stdout, "Warning: %s\n", render.SanitizeSingleLine(w))
	}
	fmt.Fprintln(a.Stdout)
	for i, e := range entries {
		fmt.Fprintf(a.Stdout, "%3d. %s  %-38s  %s\n",
			i+1, e.Timestamp.UTC().Format("2006-01-02"), render.SanitizeSingleLine(e.ID), render.SanitizeSingleLine(e.Title))
	}
	return nil
}

func (a *App) cmdFollow(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("follow", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var rf readerFlags
	fs.StringVar(&rf.resolver, "resolver", "", "DNS resolver address")
	fs.BoolVar(&rf.forceTCP, "tcp", false, "Force TCP transport")
	fs.DurationVar(&rf.timeout, "timeout", dnsclient.DefaultTimeout, "Per-query DNS timeout")
	noFetch := fs.Bool("no-fetch", false, "Subscribe without querying DNS metadata")

	reordered := reorderArgs(args, map[string]bool{"resolver": true, "timeout": true})
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: dnsblog follow [options] <domain>")
	}
	domain := fs.Arg(0)

	var meta *protocol.BlogMeta
	if !*noFetch {
		reader, cached, _ := a.buildReader(rf)
		if res, err := reader.GetBlogMeta(ctx, domain); err == nil {
			meta = &res.Meta
		} else {
			fmt.Fprintf(a.Stderr, "warning: could not fetch _blog.%s (%v); subscribing anyway\n", domain, err)
		}
		if cached != nil {
			_ = cached.Save()
		}
	}

	store, err := blog.LoadSubscriptions(UserConfigDir())
	if err != nil {
		return err
	}
	sub, added, err := store.Follow(domain, meta)
	if err != nil {
		return err
	}
	if err := store.Save(); err != nil {
		return err
	}
	if added {
		fmt.Fprintf(a.Stdout, "Following %s", sub.Domain)
	} else {
		fmt.Fprintf(a.Stdout, "Updated subscription for %s", sub.Domain)
	}
	if sub.Title != "" {
		fmt.Fprintf(a.Stdout, " (%s)", render.SanitizeSingleLine(sub.Title))
	}
	fmt.Fprintln(a.Stdout)
	if sub.PinnedKey != "" {
		fmt.Fprintf(a.Stdout, "Pinned Ed25519 key (TOFU): %s\n", sub.PinnedKey)
	}
	return nil
}

func (a *App) cmdUnfollow(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: dnsblog unfollow <domain>")
	}
	store, err := blog.LoadSubscriptions(UserConfigDir())
	if err != nil {
		return err
	}
	removed, err := store.Unfollow(args[0])
	if err != nil {
		return err
	}
	if !removed {
		fmt.Fprintf(a.Stdout, "Not following %s\n", args[0])
		return nil
	}
	if err := store.Save(); err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Unfollowed %s\n", args[0])
	return nil
}

func (a *App) cmdFeed(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("feed", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var rf readerFlags
	fs.StringVar(&rf.resolver, "resolver", "", "DNS resolver address")
	fs.BoolVar(&rf.forceTCP, "tcp", false, "Force TCP transport")
	fs.BoolVar(&rf.noCache, "no-cache", false, "Bypass local DNS cache")
	fs.DurationVar(&rf.timeout, "timeout", dnsclient.DefaultTimeout, "Per-query DNS timeout")
	limit := fs.Int("limit", 5, "Max posts per followed blog")
	format := fs.String("format", "text", "Output format: text, json, atom, rss")
	outPath := fs.String("out", "", "Write output to file instead of stdout")
	includeBody := fs.Bool("body", false, "Fetch full post bodies (automatically enabled for rss/atom)")
	interactive := fs.Bool("interactive", false, "Open interactive terminal reader")
	interactiveShort := fs.Bool("i", false, "Open interactive terminal reader")
	noColor := fs.Bool("no-color", false, "Disable ANSI colors")

	reordered := reorderArgs(args, map[string]bool{
		"resolver": true, "timeout": true, "limit": true, "format": true, "out": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return err
	}

	store, err := blog.LoadSubscriptions(UserConfigDir())
	if err != nil {
		return err
	}
	if len(store.Subscriptions) == 0 {
		fmt.Fprintln(a.Stdout, "No blogs followed yet. Run 'dnsblog follow <domain>' to subscribe.")
		return nil
	}

	fmtLower := strings.ToLower(*format)
	fetchBodies := *includeBody || fmtLower == "atom" || fmtLower == "rss"

	reader, cached, _ := a.buildReader(rf)
	feedRes := reader.FetchFeed(ctx, store.Subscriptions, *limit, fetchBodies)
	if cached != nil {
		_ = cached.Save()
	}

	if *interactive || *interactiveShort {
		entries := make([]render.ReaderEntry, len(feedRes.Items))
		for i, it := range feedRes.Items {
			entries[i] = render.ReaderEntry{
				Domain:    it.Domain,
				BlogTitle: it.BlogTitle,
				PostID:    it.PostID,
				Title:     it.Title,
				Timestamp: it.Timestamp.UTC().Format("2006-01-02"),
			}
		}
		return render.RunInteractiveReader(ctx, a.Stdin, a.Stdout, "DNSBLOG Feed", entries, func(c context.Context, d, id string) (render.RenderedPost, error) {
			p, err := reader.ReadPost(c, d, id)
			if cached != nil {
				_ = cached.Save()
			}
			if err != nil {
				return render.RenderedPost{}, err
			}
			return toRenderedPost(p), nil
		}, render.Options{Width: 80, Color: shouldUseColor(*noColor, a.Stdout)})
	}

	var output []byte
	switch fmtLower {
	case "text":
		var b strings.Builder
		for _, w := range feedRes.Warnings {
			fmt.Fprintf(&b, "Warning: %s\n", render.SanitizeSingleLine(w))
		}
		for _, e := range feedRes.Errors {
			fmt.Fprintf(&b, "Error:   %s\n", render.SanitizeSingleLine(e))
		}
		if len(feedRes.Items) == 0 {
			b.WriteString("No posts found across followed blogs.\n")
		} else {
			for i, it := range feedRes.Items {
				fmt.Fprintf(&b, "%3d. %s  %-24s  %s (%s)\n",
					i+1,
					it.Timestamp.UTC().Format("2006-01-02"),
					render.SanitizeSingleLine(it.Domain),
					render.SanitizeSingleLine(it.Title),
					render.SanitizeSingleLine(it.PostID),
				)
			}
		}
		output = []byte(b.String())
	case "json":
		output, err = json.MarshalIndent(feedRes, "", "  ")
		if err != nil {
			return err
		}
		output = append(output, '\n')
	case "atom":
		output, err = blog.GenerateAtomFeed("dnsblog local feed", "urn:dnsblog:local-feed", feedRes.Items)
		if err != nil {
			return err
		}
		output = append(output, '\n')
	case "rss":
		output, err = blog.GenerateRSSFeed("dnsblog local feed", "Local feed generated from DNSBLOG/1 TXT records", feedRes.Items)
		if err != nil {
			return err
		}
		output = append(output, '\n')
	default:
		return fmt.Errorf("unknown format %q (supported: text, json, atom, rss)", *format)
	}

	if *outPath != "" {
		if err := os.WriteFile(*outPath, output, 0o644); err != nil {
			return err
		}
		fmt.Fprintf(a.Stdout, "Wrote %s feed (%d item(s)) to %s\n", fmtLower, len(feedRes.Items), *outPath)
		return nil
	}
	_, err = a.Stdout.Write(output)
	return err
}

func (a *App) cmdVerify(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var rf readerFlags
	fs.StringVar(&rf.resolver, "resolver", "", "DNS resolver address")
	fs.BoolVar(&rf.forceTCP, "tcp", false, "Force TCP transport")
	fs.BoolVar(&rf.noCache, "no-cache", true, "Bypass local DNS cache (default true for verify)")
	fs.DurationVar(&rf.timeout, "timeout", dnsclient.DefaultTimeout, "Per-query DNS timeout")
	jsonOut := fs.Bool("json", false, "Output structured JSON")

	reordered := reorderArgs(args, map[string]bool{"resolver": true, "timeout": true})
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: dnsblog verify [options] <domain>")
	}
	domain := fs.Arg(0)

	reader, cached, _ := a.buildReader(rf)
	report := reader.VerifyBlog(ctx, domain)
	if cached != nil {
		_ = cached.Save()
	}

	if *jsonOut {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		status := "PASS"
		if !report.OK {
			status = "FAIL"
		}
		fmt.Fprintf(a.Stdout, "Verification %s for %s (%d DNS queries)\n", status, render.SanitizeSingleLine(report.Domain), report.QueriesUsed)
		if report.BlogMeta != nil {
			fmt.Fprintf(a.Stdout, "  Blog:      %s (version %s)\n", render.SanitizeSingleLine(report.BlogMeta.Title), report.BlogMeta.Version)
			if report.BlogMeta.PublicKey != "" {
				fmt.Fprintf(a.Stdout, "  Key:       %s\n", report.BlogMeta.PublicKey)
			}
		}
		if report.LatestID != "" {
			fmt.Fprintf(a.Stdout, "  Latest:    %s\n", report.LatestID)
		}
		adStr := "no"
		if report.AuthenticatedData {
			adStr = "yes (AD bit set by resolver)"
		}
		fmt.Fprintf(a.Stdout, "  DNSSEC AD: %s\n", adStr)
		fmt.Fprintf(a.Stdout, "  Posts:     %d verified\n", len(report.Posts))
		for _, p := range report.Posts {
			mark := "OK"
			if !p.OK {
				mark = "FAIL"
			}
			fmt.Fprintf(a.Stdout, "    [%s] %-36s (%dB, %d chunk(s), sig=%s)\n",
				mark, render.SanitizeSingleLine(p.ID), p.Size, p.Chunks, p.Signature.State)
			if p.Error != "" {
				fmt.Fprintf(a.Stdout, "         error: %s\n", render.SanitizeSingleLine(p.Error))
			}
		}
		for _, w := range report.Warnings {
			fmt.Fprintf(a.Stdout, "  Warning: %s\n", render.SanitizeSingleLine(w))
		}
		for _, e := range report.Errors {
			fmt.Fprintf(a.Stdout, "  Error:   %s\n", render.SanitizeSingleLine(e))
		}
	}

	if !report.OK {
		return fmt.Errorf("verification failed with %d error(s)", len(report.Errors))
	}
	return nil
}

func (a *App) cmdExport(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var rf readerFlags
	fs.StringVar(&rf.resolver, "resolver", "", "DNS resolver address")
	fs.BoolVar(&rf.forceTCP, "tcp", false, "Force TCP transport")
	fs.BoolVar(&rf.noCache, "no-cache", false, "Bypass local DNS cache")
	fs.DurationVar(&rf.timeout, "timeout", dnsclient.DefaultTimeout, "Per-query DNS timeout")
	format := fs.String("format", "markdown", "Export format: markdown, json, atom, rss")
	outPath := fs.String("out", "", "Output directory (for markdown) or file path (for json/atom/rss)")

	reordered := reorderArgs(args, map[string]bool{"resolver": true, "timeout": true, "format": true, "out": true})
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: dnsblog export [options] <domain>")
	}
	domain := fs.Arg(0)

	reader, cached, _ := a.buildReader(rf)
	metaRes, _ := reader.GetBlogMeta(ctx, domain)
	arch, err := reader.GetArchive(ctx, domain)
	if err != nil {
		return err
	}

	var posts []blog.PostResult
	var feedItems []blog.FeedItem
	blogTitle := arch.Domain
	if metaRes.Meta.Title != "" {
		blogTitle = metaRes.Meta.Title
	}
	for _, entry := range arch.Entries {
		p, err := reader.ReadPost(ctx, arch.Domain, entry.ID)
		if err != nil {
			return fmt.Errorf("read post %s: %w", entry.ID, err)
		}
		posts = append(posts, p)
		feedItems = append(feedItems, blog.FeedItem{
			Domain:    arch.Domain,
			BlogTitle: blogTitle,
			PostID:    p.Manifest.ID,
			Title:     p.Manifest.Title,
			Author:    p.Manifest.Author,
			Summary:   p.Manifest.Summary,
			Body:      p.Body,
			Timestamp: p.Manifest.Timestamp,
		})
	}
	if cached != nil {
		_ = cached.Save()
	}

	fmtLower := strings.ToLower(*format)
	switch fmtLower {
	case "markdown":
		dir := *outPath
		if dir == "" {
			dir = arch.Domain + "-export"
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		for _, p := range posts {
			ext := ".md"
			if p.Manifest.ContentType == protocol.ContentTypePlain {
				ext = ".txt"
			}
			var b strings.Builder
			b.WriteString("---\n")
			fmt.Fprintf(&b, "title: %q\n", p.Manifest.Title)
			fmt.Fprintf(&b, "date: %s\n", p.Manifest.Timestamp.UTC().Format(time.RFC3339))
			fmt.Fprintf(&b, "id: %s\n", p.Manifest.ID)
			if p.Manifest.Author != "" {
				fmt.Fprintf(&b, "author: %q\n", p.Manifest.Author)
			}
			if p.Manifest.Summary != "" {
				fmt.Fprintf(&b, "summary: %q\n", p.Manifest.Summary)
			}
			if len(p.Manifest.Tags) > 0 {
				fmt.Fprintf(&b, "tags: [%s]\n", strings.Join(p.Manifest.Tags, ", "))
			}
			b.WriteString("---\n\n")
			b.WriteString(p.Body)
			if err := os.WriteFile(filepath.Join(dir, p.Manifest.ID+ext), []byte(b.String()), 0o644); err != nil {
				return err
			}
		}
		fmt.Fprintf(a.Stdout, "Exported %d post(s) from %s to %s/\n", len(posts), arch.Domain, dir)
		return nil

	case "json":
		bundle := map[string]any{
			"domain": arch.Domain,
			"meta":   metaRes.Meta,
			"posts":  posts,
		}
		data, err := json.MarshalIndent(bundle, "", "  ")
		if err != nil {
			return err
		}
		data = append(data, '\n')
		return a.writeOrPrint(*outPath, data, fmt.Sprintf("Exported %d post(s) to %s\n", len(posts), *outPath))

	case "atom":
		data, err := blog.GenerateAtomFeed(blogTitle, "urn:dnsblog:"+arch.Domain, feedItems)
		if err != nil {
			return err
		}
		data = append(data, '\n')
		return a.writeOrPrint(*outPath, data, fmt.Sprintf("Exported Atom feed (%d post(s)) to %s\n", len(posts), *outPath))

	case "rss":
		data, err := blog.GenerateRSSFeed(blogTitle, metaRes.Meta.Description, feedItems)
		if err != nil {
			return err
		}
		data = append(data, '\n')
		return a.writeOrPrint(*outPath, data, fmt.Sprintf("Exported RSS feed (%d post(s)) to %s\n", len(posts), *outPath))

	default:
		return fmt.Errorf("unknown export format %q (supported: markdown, json, atom, rss)", *format)
	}
}

func (a *App) writeOrPrint(path string, data []byte, notice string) error {
	if path == "" {
		_, err := a.Stdout.Write(data)
		return err
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return err
	}
	fmt.Fprint(a.Stdout, notice)
	return nil
}

func (a *App) cmdDoctor(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	resolverFlag := fs.String("resolver", "", "DNS resolver to test")
	domainFlag := fs.String("domain", "", "Optional blog domain to probe")
	cfgPath := fs.String("config", DefaultConfigFile, "Path to dnsblog.json")
	timeout := fs.Duration("timeout", 3*time.Second, "Diagnostic query timeout")

	reordered := reorderArgs(args, map[string]bool{"resolver": true, "domain": true, "config": true, "timeout": true})
	if err := fs.Parse(reordered); err != nil {
		return err
	}

	fmt.Fprintf(a.Stdout, "dnsblog doctor (%s, %s/%s, protocol %s)\n\n", Version, runtime.GOOS, runtime.GOARCH, protocol.ProtocolVersion)

	resolvers := dnsclient.SystemResolvers()
	if *resolverFlag != "" {
		resolvers = []string{dnsclient.NormalizeResolverAddr(*resolverFlag)}
	}
	fmt.Fprintf(a.Stdout, "[OK]   Resolvers:   %s\n", strings.Join(resolvers, ", "))

	probeName := "example.org"
	if *domainFlag != "" {
		probeName = protocol.BlogRecordName(*domainFlag)
	}

	udpClient := dnsclient.NewClient(resolvers...)
	udpClient.Timeout = *timeout
	resUDP, errUDP := udpClient.LookupTXT(ctx, probeName)
	if errUDP != nil && !dnsclient.IsNXDomain(errUDP) {
		fmt.Fprintf(a.Stdout, "[WARN] UDP DNS:     query %s failed: %v\n", probeName, errUDP)
	} else {
		fmt.Fprintf(a.Stdout, "[OK]   UDP DNS:     reachable via %s (RTT %s, RCODE %s)\n", resUDP.Resolver, resUDP.RTT.Round(time.Millisecond), dnsclient.RCodeName(resUDP.RCode))
	}

	tcpClient := dnsclient.NewClient(resolvers...)
	tcpClient.Timeout = *timeout
	tcpClient.ForceTCP = true
	resTCP, errTCP := tcpClient.LookupTXT(ctx, probeName)
	if errTCP != nil && !dnsclient.IsNXDomain(errTCP) {
		fmt.Fprintf(a.Stdout, "[WARN] TCP DNS:     fallback query %s failed: %v\n", probeName, errTCP)
	} else {
		fmt.Fprintf(a.Stdout, "[OK]   TCP DNS:     reachable via %s (RTT %s, RCODE %s)\n", resTCP.Resolver, resTCP.RTT.Round(time.Millisecond), dnsclient.RCodeName(resTCP.RCode))
	}

	fmt.Fprintf(a.Stdout, "[OK]   Config dir:  %s\n", UserConfigDir())
	fmt.Fprintf(a.Stdout, "[OK]   Cache dir:   %s\n", UserCacheDir())

	if cfg, err := LoadProjectConfig(*cfgPath); err == nil {
		fmt.Fprintf(a.Stdout, "[OK]   Workspace:   %s (domain=%s, provider=%s)\n", *cfgPath, cfg.Domain, cfg.Provider)
		if cfg.SigningKeyPath != "" {
			kpPath := cfg.SigningKeyPath
			if !filepath.IsAbs(kpPath) {
				kpPath = filepath.Join(filepath.Dir(*cfgPath), kpPath)
			}
			if info, serr := os.Stat(kpPath); serr != nil {
				fmt.Fprintf(a.Stdout, "[WARN] Signing key: missing at %s\n", kpPath)
			} else if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
				fmt.Fprintf(a.Stdout, "[WARN] Signing key: %s has loose permissions %04o (recommend chmod 0600)\n", kpPath, info.Mode().Perm())
			} else {
				fmt.Fprintf(a.Stdout, "[OK]   Signing key: %s (mode %04o)\n", kpPath, info.Mode().Perm())
			}
		}
	} else {
		fmt.Fprintf(a.Stdout, "[INFO] Workspace:   no %s in current directory (fine for reading)\n", *cfgPath)
	}

	if tok, src := LoadCloudflareToken(); tok != "" {
		fmt.Fprintf(a.Stdout, "[OK]   Cloudflare:  token loaded from %s (value hidden)\n", src)
	} else {
		fmt.Fprintf(a.Stdout, "[INFO] Cloudflare:  no token set (not needed for reading or zonefile export)\n")
	}
	return nil
}

func (a *App) cmdKey(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: dnsblog key <show|rotate> [--config dnsblog.json]")
	}
	sub := args[0]
	fs := flag.NewFlagSet("key "+sub, flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	cfgPath := fs.String("config", DefaultConfigFile, "Path to dnsblog.json")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	cfg, err := LoadProjectConfig(*cfgPath)
	if err != nil {
		return fmt.Errorf("load %s: %w", *cfgPath, err)
	}

	switch sub {
	case "show":
		if cfg.PublicKey == "" {
			fmt.Fprintln(a.Stdout, "No active Ed25519 signing key configured.")
			return nil
		}
		fmt.Fprintf(a.Stdout, "Active key (pk):        %s\n", cfg.PublicKey)
		if cfg.PrevPublicKey != "" {
			fmt.Fprintf(a.Stdout, "Previous key (pk_prev): %s\n", cfg.PrevPublicKey)
		}
		return nil

	case "rotate":
		newKP, err := protocol.GenerateKeyPair("")
		if err != nil {
			return err
		}
		keyRel := cfg.SigningKeyPath
		if keyRel == "" {
			keyRel = filepath.Join(".dnsblog", "signing.key.json")
		}
		keyFull := keyRel
		if !filepath.IsAbs(keyFull) {
			keyFull = filepath.Join(filepath.Dir(*cfgPath), keyFull)
		}
		if err := SaveKeyPair(keyFull, newKP); err != nil {
			return err
		}
		cfg.PrevPublicKey = cfg.PublicKey
		cfg.PublicKey = protocol.FormatPublicKeyField(newKP.KeyID, newKP.PublicKey)
		cfg.SigningKeyPath = keyRel
		if err := SaveProjectConfig(*cfgPath, cfg); err != nil {
			return err
		}
		fmt.Fprintf(a.Stdout, "Rotated Ed25519 signing key in %s\n", *cfgPath)
		fmt.Fprintf(a.Stdout, "  New active pk:      %s\n", cfg.PublicKey)
		if cfg.PrevPublicKey != "" {
			fmt.Fprintf(a.Stdout, "  Retained pk_prev:   %s\n", cfg.PrevPublicKey)
		}
		fmt.Fprintln(a.Stdout, "Publish a post to update _blog.<domain> with the rotated key.")
		return nil

	default:
		return fmt.Errorf("unknown key subcommand %q (supported: show, rotate)", sub)
	}
}

func toRenderedPost(p blog.PostResult) render.RenderedPost {
	ad := "no"
	if p.AuthenticatedData {
		ad = "yes"
	}
	return render.RenderedPost{
		Domain:      p.Domain,
		PostID:      p.Manifest.ID,
		Title:       p.Manifest.Title,
		Author:      p.Manifest.Author,
		Timestamp:   p.Manifest.Timestamp.UTC().Format(time.RFC3339),
		ContentType: p.Manifest.ContentType,
		SHA256:      p.Manifest.SHA256[:16],
		Signature:   string(p.Signature.State),
		DNSSEC:      ad,
		Body:        p.Body,
	}
}
