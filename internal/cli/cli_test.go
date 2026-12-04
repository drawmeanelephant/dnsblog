package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/drawmeanelephant/dnsblog/internal/dnsclient"
	"github.com/drawmeanelephant/dnsblog/internal/provider"
)

func TestCLIEndToEndAllCommands(t *testing.T) {
	srv, err := dnsclient.NewTestServer()
	if err != nil {
		t.Fatalf("NewTestServer: %v", err)
	}
	defer srv.Close()

	mockProv := provider.NewMockProvider(srv)

	workDir := t.TempDir()
	cfgDir := filepath.Join(workDir, "user-config")
	cacheDir := filepath.Join(workDir, "user-cache")
	t.Setenv("DNSBLOG_CONFIG_DIR", cfgDir)
	t.Setenv("DNSBLOG_CACHE_DIR", cacheDir)
	t.Setenv("CLOUDFLARE_API_TOKEN", "") // Verify reading never needs Cloudflare token

	runCLI := func(stdin string, args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		app := &App{
			Stdin:  strings.NewReader(stdin),
			Stdout: &out,
			Stderr: &errBuf,
			ProviderFactory: func(_ string, _ ProjectConfig, _, _ string) (provider.Provider, error) {
				return mockProv, nil
			},
		}
		code := app.Run(context.Background(), args)
		return code, out.String(), errBuf.String()
	}

	cfgPath := filepath.Join(workDir, "dnsblog.json")

	// 1. init --sign
	code, out, errOut := runCLI("", "init", "--dir", workDir, "--domain", "example.org", "--title", "CLI Test Blog", "--author", "Ada", "--sign")
	if code != 0 {
		t.Fatalf("init failed (%d): stdout=%s stderr=%s", code, out, errOut)
	}
	if !strings.Contains(out, "Generated Ed25519 signing key") {
		t.Fatalf("expected signing key notice in init output:\n%s", out)
	}

	// Create sample post file
	post1Path := filepath.Join(workDir, "hello.md")
	post1Content := "---\ntitle: \"The Web Is Optional 🌍\"\ndate: 2026-12-03T12:00:00Z\ntags: [dns, test]\nsummary: \"First post via CLI\"\n---\n\n# The Web Is Optional 🌍\n\nHello from **DNS** TXT records!\n"
	if err := os.WriteFile(post1Path, []byte(post1Content), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. records <file>
	code, out, errOut = runCLI("", "records", "--config", cfgPath, "--include-discovery", post1Path)
	if code != 0 {
		t.Fatalf("records failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, "_blog.example.org.") || !strings.Contains(out, "IN TXT") {
		t.Fatalf("unexpected records zone output:\n%s", out)
	}

	// 3. publish --dry-run <file>
	code, out, errOut = runCLI("", "publish", "--dry-run", "--config", cfgPath, post1Path)
	if code != 0 {
		t.Fatalf("publish --dry-run failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, "Dry run complete") {
		t.Fatalf("expected dry-run notice:\n%s", out)
	}
	if len(mockProv.AllRecords()) != 0 {
		t.Fatalf("dry-run must not write DNS records, got %d", len(mockProv.AllRecords()))
	}

	// 4. publish <file>
	code, out, errOut = runCLI("", "publish", "--config", cfgPath, post1Path)
	if code != 0 {
		t.Fatalf("publish failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, "Published ") {
		t.Fatalf("expected Published confirmation:\n%s", out)
	}

	// 5. latest <domain>
	code, out, errOut = runCLI("", "latest", "--resolver", srv.Addr(), "example.org")
	if code != 0 {
		t.Fatalf("latest failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, "The Web Is Optional 🌍") {
		t.Fatalf("latest missing post title:\n%s", out)
	}

	// 6. read <domain>
	code, out, errOut = runCLI("", "read", "--resolver", srv.Addr(), "--no-color", "example.org")
	if code != 0 {
		t.Fatalf("read failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, "SHA-256 OK") || !strings.Contains(out, "Sig: valid") || !strings.Contains(out, "Hello from DNS TXT records!") {
		t.Fatalf("read output unexpected:\n%s", out)
	}

	// 7. archive <domain> (text & interactive)
	code, out, errOut = runCLI("", "archive", "--resolver", srv.Addr(), "example.org")
	if code != 0 || !strings.Contains(out, "The Web Is Optional 🌍") {
		t.Fatalf("archive failed (%d): out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = runCLI("1\n\nq\n", "archive", "-i", "--resolver", srv.Addr(), "--no-color", "example.org")
	if code != 0 || !strings.Contains(out, "Hello from DNS TXT records!") {
		t.Fatalf("archive -i failed (%d): out=%s err=%s", code, out, errOut)
	}

	// 8. follow + feed (text, atom, rss) + unfollow
	code, out, errOut = runCLI("", "follow", "--resolver", srv.Addr(), "example.org")
	if code != 0 || !strings.Contains(out, "Pinned Ed25519 key") {
		t.Fatalf("follow failed (%d): out=%s err=%s", code, out, errOut)
	}

	code, out, errOut = runCLI("", "feed", "--resolver", srv.Addr())
	if code != 0 || !strings.Contains(out, "The Web Is Optional 🌍") {
		t.Fatalf("feed failed (%d): out=%s err=%s", code, out, errOut)
	}

	atomFile := filepath.Join(workDir, "feed.atom")
	code, out, errOut = runCLI("", "feed", "--resolver", srv.Addr(), "--format", "atom", "--out", atomFile)
	if code != 0 {
		t.Fatalf("feed atom failed (%d): %s", code, errOut)
	}
	atomBytes, err := os.ReadFile(atomFile)
	if err != nil || !strings.Contains(string(atomBytes), "http://www.w3.org/2005/Atom") {
		t.Fatalf("atom file invalid: err=%v content=%s", err, string(atomBytes))
	}

	code, out, errOut = runCLI("", "feed", "--resolver", srv.Addr(), "--format", "rss")
	if code != 0 || !strings.Contains(out, `<rss version="2.0">`) {
		t.Fatalf("feed rss failed (%d): out=%s err=%s", code, out, errOut)
	}

	code, out, errOut = runCLI("", "unfollow", "example.org")
	if code != 0 || !strings.Contains(out, "Unfollowed example.org") {
		t.Fatalf("unfollow failed (%d): out=%s err=%s", code, out, errOut)
	}

	// 9. verify <domain>
	code, out, errOut = runCLI("", "verify", "--resolver", srv.Addr(), "example.org")
	if code != 0 || !strings.Contains(out, "Verification PASS") {
		t.Fatalf("verify failed (%d): out=%s err=%s", code, out, errOut)
	}

	// 10. export <domain> (markdown & json)
	exportDir := filepath.Join(workDir, "exported")
	code, out, errOut = runCLI("", "export", "--resolver", srv.Addr(), "--format", "markdown", "--out", exportDir, "example.org")
	if code != 0 {
		t.Fatalf("export markdown failed (%d): %s", code, errOut)
	}
	entries, err := os.ReadDir(exportDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 exported markdown file, got %v (err=%v)", entries, err)
	}

	// 11. doctor
	code, out, errOut = runCLI("", "doctor", "--resolver", srv.Addr(), "--domain", "example.org", "--config", cfgPath)
	if code != 0 || !strings.Contains(out, "[OK]   UDP DNS:") || !strings.Contains(out, "[OK]   TCP DNS:") {
		t.Fatalf("doctor failed (%d): out=%s err=%s", code, out, errOut)
	}

	// 12. key show & key rotate + publish second post verifying old post STILL verifies via pk_prev!
	code, out, errOut = runCLI("", "key", "show", "--config", cfgPath)
	if code != 0 || !strings.Contains(out, "Active key (pk):") {
		t.Fatalf("key show failed (%d): out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = runCLI("", "key", "rotate", "--config", cfgPath)
	if code != 0 || !strings.Contains(out, "Retained pk_prev:") {
		t.Fatalf("key rotate failed (%d): out=%s err=%s", code, out, errOut)
	}

	post2Path := filepath.Join(workDir, "post2.md")
	if err := os.WriteFile(post2Path, []byte("---\ntitle: \"After Key Rotation\"\ndate: 2026-12-03T18:00:00Z\n---\n\nSigned with new key.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runCLI("", "publish", "--config", cfgPath, post2Path)
	if code != 0 {
		t.Fatalf("publish post2 after rotation failed (%d): %s", code, errOut)
	}

	// Verify BOTH old post (signed with pk_prev) and new post (signed with pk) pass!
	code, out, errOut = runCLI("", "verify", "--resolver", srv.Addr(), "example.org")
	if code != 0 || !strings.Contains(out, "2 verified") {
		t.Fatalf("verify after key rotation failed (%d): out=%s err=%s", code, out, errOut)
	}
}
