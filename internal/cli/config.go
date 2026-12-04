package cli

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/drawmeanelephant/dnsblog/internal/protocol"
)

const DefaultConfigFile = "dnsblog.json"

type ProjectConfig struct {
	Domain          string `json:"domain"`
	Title           string `json:"title"`
	Description     string `json:"description,omitempty"`
	Author          string `json:"author,omitempty"`
	Lang            string `json:"lang,omitempty"`
	URL             string `json:"url,omitempty"`
	Provider        string `json:"provider,omitempty"`
	ZoneID          string `json:"zone_id,omitempty"`
	ZonefilePath    string `json:"zonefile_path,omitempty"`
	SigningKeyPath  string `json:"signing_key_path,omitempty"`
	PublicKey       string `json:"pk,omitempty"`
	PrevPublicKey   string `json:"pk_prev,omitempty"`
	TTLImmutable    uint32 `json:"ttl_immutable,omitempty"`
	TTLMutable      uint32 `json:"ttl_mutable,omitempty"`
	MaxChunkData    int    `json:"max_chunk_data,omitempty"`
	MaxTXTBytes     int    `json:"max_txt_bytes,omitempty"`
	ArchivePageSize int    `json:"archive_page_size,omitempty"`
}

func (c ProjectConfig) BlogMeta() protocol.BlogMeta {
	return protocol.BlogMeta{
		Version:       protocol.ProtocolVersion,
		Title:         c.Title,
		Description:   c.Description,
		Author:        c.Author,
		Lang:          c.Lang,
		URL:           c.URL,
		PublicKey:     c.PublicKey,
		PrevPublicKey: c.PrevPublicKey,
	}
}

func LoadProjectConfig(path string) (ProjectConfig, error) {
	if path == "" {
		path = DefaultConfigFile
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ProjectConfig{}, err
	}
	var cfg ProjectConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return ProjectConfig{}, fmt.Errorf("parse %s: %w", path, err)
	}
	return cfg, nil
}

func SaveProjectConfig(path string, cfg ProjectConfig) error {
	if path == "" {
		path = DefaultConfigFile
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

type storedKeyFile struct {
	KeyID      string `json:"key_id"`
	PublicKey  string `json:"public_key"`
	PrivateKey string `json:"private_key"`
}

func SaveKeyPair(path string, kp protocol.KeyPair) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	sf := storedKeyFile{
		KeyID:      kp.KeyID,
		PublicKey:  base64.RawURLEncoding.EncodeToString(kp.PublicKey),
		PrivateKey: base64.RawURLEncoding.EncodeToString(kp.PrivateKey),
	}
	data, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o600)
}

func LoadKeyPair(path string) (protocol.KeyPair, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return protocol.KeyPair{}, err
	}
	var sf storedKeyFile
	if err := json.Unmarshal(data, &sf); err != nil {
		return protocol.KeyPair{}, fmt.Errorf("parse signing key %s: %w", path, err)
	}
	pub, err := base64.RawURLEncoding.DecodeString(sf.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return protocol.KeyPair{}, fmt.Errorf("invalid public key in %s", path)
	}
	priv, err := base64.RawURLEncoding.DecodeString(sf.PrivateKey)
	if err != nil || len(priv) != ed25519.PrivateKeySize {
		return protocol.KeyPair{}, fmt.Errorf("invalid private key in %s", path)
	}
	return protocol.KeyPair{
		KeyID:      sf.KeyID,
		PublicKey:  ed25519.PublicKey(pub),
		PrivateKey: ed25519.PrivateKey(priv),
	}, nil
}

func UserConfigDir() string {
	if env := strings.TrimSpace(os.Getenv("DNSBLOG_CONFIG_DIR")); env != "" {
		return env
	}
	base, err := os.UserConfigDir()
	if err != nil || base == "" {
		return filepath.Join(".", ".dnsblog-config")
	}
	return filepath.Join(base, "dnsblog")
}

func UserCacheDir() string {
	if env := strings.TrimSpace(os.Getenv("DNSBLOG_CACHE_DIR")); env != "" {
		return env
	}
	base, err := os.UserCacheDir()
	if err != nil || base == "" {
		return filepath.Join(os.TempDir(), "dnsblog-cache")
	}
	return filepath.Join(base, "dnsblog")
}

func LoadCloudflareToken() (string, string) {
	if tok := strings.TrimSpace(os.Getenv("CLOUDFLARE_API_TOKEN")); tok != "" {
		return tok, "CLOUDFLARE_API_TOKEN"
	}
	tokenFile := filepath.Join(UserConfigDir(), "cloudflare.token")
	if data, err := os.ReadFile(tokenFile); err == nil {
		if tok := strings.TrimSpace(string(data)); tok != "" {
			return tok, tokenFile
		}
	}
	return "", ""
}
