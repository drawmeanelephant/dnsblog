package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/drawmeanelephant/dnsblog/internal/blog"
	"github.com/drawmeanelephant/dnsblog/internal/dnsclient"
	"github.com/drawmeanelephant/dnsblog/internal/protocol"
	"github.com/drawmeanelephant/dnsblog/internal/provider"
)

var Version = "dev"

type App struct {
	Stdin           io.Reader
	Stdout          io.Writer
	Stderr          io.Writer
	ProviderFactory func(name string, cfg ProjectConfig, zonefileOverride, zoneIDOverride string) (provider.Provider, error)
}

func NewApp() *App {
	return &App{
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	}
}

func (a *App) Run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		a.printUsage()
		return 0
	}
	cmd := args[0]
	rest := args[1:]

	var err error
	switch cmd {
	case "-h", "--help", "help":
		a.printUsage()
		return 0
	case "-v", "--version", "version":
		fmt.Fprintf(a.Stdout, "dnsblog %s (protocol %s)\n", Version, protocol.ProtocolVersion)
		return 0
	case "init":
		err = a.cmdInit(rest)
	case "publish":
		err = a.cmdPublish(ctx, rest)
	case "read":
		err = a.cmdRead(ctx, rest)
	case "latest":
		err = a.cmdLatest(ctx, rest)
	case "archive":
		err = a.cmdArchive(ctx, rest)
	case "follow":
		err = a.cmdFollow(ctx, rest)
	case "unfollow":
		err = a.cmdUnfollow(rest)
	case "feed":
		err = a.cmdFeed(ctx, rest)
	case "verify":
		err = a.cmdVerify(ctx, rest)
	case "export":
		err = a.cmdExport(ctx, rest)
	case "doctor":
		err = a.cmdDoctor(ctx, rest)
	case "records":
		err = a.cmdRecords(rest)
	case "key":
		err = a.cmdKey(rest)
	default:
		fmt.Fprintf(a.Stderr, "Unknown command %q. Run 'dnsblog --help' for usage.\n", cmd)
		return 2
	}

	if err != nil {
		fmt.Fprintf(a.Stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func (a *App) printUsage() {
	fmt.Fprint(a.Stdout, `dnsblog — Decentralized text publishing over DNS.
The web is optional.

Usage:
  dnsblog <command> [options] [arguments]

Publishing commands:
  init                      Initialize a dnsblog.json workspace (and optional signing key)
  publish <file>            Publish a Markdown/text post to DNS (supports --dry-run)
  records <file>            Generate DNS TXT records for a post without publishing
  key <show|rotate>         Inspect or rotate the Ed25519 post signing key

Reading & discovery commands (no account or API token required):
  read <domain> [post-id]   Read and verify a post (defaults to latest)
  latest <domain>           Show the latest published post pointer
  archive <domain>          List all archived posts (supports -i interactive reader)
  follow <domain>           Subscribe to a blog locally (with TOFU key pinning)
  unfollow <domain>         Remove a local subscription
  feed                      Show chronological feed or generate local RSS/Atom XML
  verify <domain>           Audit protocol validity, SHA-256, signatures, and consistency
  export <domain>           Export a DNS blog to local Markdown, JSON, RSS, or Atom

Diagnostics:
  doctor                    Check DNS resolvers, UDP/TCP connectivity, config, and credentials
  version                   Print version and protocol identifier

Run 'dnsblog <command> --help' for command-specific flags.
`)
}

type readerFlags struct {
	resolver  string
	forceTCP  bool
	noCache   bool
	timeout   time.Duration
	maxSize   int
	maxChunks int
}

func (a *App) buildReader(rf readerFlags) (*blog.Reader, *blog.CachedLookup, *dnsclient.Client) {
	var resolvers []string
	if strings.TrimSpace(rf.resolver) != "" {
		for _, r := range strings.Split(rf.resolver, ",") {
			if tr := strings.TrimSpace(r); tr != "" {
				resolvers = append(resolvers, tr)
			}
		}
	}
	client := dnsclient.NewClient(resolvers...)
	if rf.timeout > 0 {
		client.Timeout = rf.timeout
	}
	client.ForceTCP = rf.forceTCP

	var lookup blog.TXTLookup = client
	var cached *blog.CachedLookup
	if !rf.noCache {
		cached = blog.NewCachedLookup(client, UserCacheDir())
		lookup = cached
	}

	reader := blog.NewReader(lookup)
	if rf.maxSize > 0 {
		reader.Limits.MaxPostSize = rf.maxSize
	}
	if rf.maxChunks > 0 {
		reader.Limits.MaxChunks = rf.maxChunks
	}
	return reader, cached, client
}

func (a *App) resolveProvider(name string, cfg ProjectConfig, zonefileOverride, zoneIDOverride string) (provider.Provider, error) {
	if a.ProviderFactory != nil {
		return a.ProviderFactory(name, cfg, zonefileOverride, zoneIDOverride)
	}
	provName := strings.ToLower(strings.TrimSpace(name))
	if provName == "" {
		provName = strings.ToLower(strings.TrimSpace(cfg.Provider))
	}
	if provName == "" {
		provName = "cloudflare"
	}

	switch provName {
	case "cloudflare":
		tok, _ := LoadCloudflareToken()
		zoneID := strings.TrimSpace(zoneIDOverride)
		if zoneID == "" {
			zoneID = strings.TrimSpace(os.Getenv("CLOUDFLARE_ZONE_ID"))
		}
		if zoneID == "" {
			zoneID = cfg.ZoneID
		}
		return provider.NewCloudflareProvider(provider.CloudflareConfig{
			APIToken: tok,
			ZoneID:   zoneID,
		})
	case "zonefile":
		path := strings.TrimSpace(zonefileOverride)
		if path == "" {
			path = cfg.ZonefilePath
		}
		if path == "" {
			path = cfg.Domain + ".zone"
		}
		return provider.NewZonefileProvider(path), nil
	default:
		return nil, fmt.Errorf("unknown publishing provider %q (supported: cloudflare, zonefile)", provName)
	}
}

func reorderArgs(args []string, valueFlags map[string]bool) []string {
	var flags []string
	var positionals []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flags = append(flags, arg)
			if !strings.Contains(arg, "=") {
				name := strings.TrimLeft(arg, "-")
				if valueFlags[name] && i+1 < len(args) {
					i++
					flags = append(flags, args[i])
				}
			}
		} else {
			positionals = append(positionals, arg)
		}
	}
	return append(flags, positionals...)
}

func shouldUseColor(noColor bool, out io.Writer) bool {
	if noColor || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	if f, ok := out.(*os.File); ok {
		info, err := f.Stat()
		if err == nil && (info.Mode()&os.ModeCharDevice) != 0 {
			return true
		}
	}
	return false
}
