package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/drawmeanelephant/dnsblog/internal/protocol"
)

const (
	DefaultCloudflareBaseURL      = "https://api.cloudflare.com/client/v4"
	DefaultCloudflareMaxRecords   = 1000
	DefaultCloudflareMaxTXTLength = 2048
)

type CloudflareConfig struct {
	APIToken   string
	ZoneID     string
	BaseURL    string
	HTTPClient *http.Client
	MaxRecords int
}

type CloudflareProvider struct {
	token      string
	zoneID     string
	baseURL    string
	httpClient *http.Client
	maxRecords int
	mu         sync.Mutex
	zoneCache  map[string]string
}

func NewCloudflareProvider(cfg CloudflareConfig) (*CloudflareProvider, error) {
	token := strings.TrimSpace(cfg.APIToken)
	if token == "" {
		return nil, fmt.Errorf("cloudflare API token is required (set CLOUDFLARE_API_TOKEN or store via dnsblog)")
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = DefaultCloudflareBaseURL
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	maxRecs := cfg.MaxRecords
	if maxRecs <= 0 {
		maxRecs = DefaultCloudflareMaxRecords
	}
	return &CloudflareProvider{
		token:      token,
		zoneID:     strings.TrimSpace(cfg.ZoneID),
		baseURL:    baseURL,
		httpClient: hc,
		maxRecords: maxRecs,
		zoneCache:  make(map[string]string),
	}, nil
}

func (c *CloudflareProvider) Name() string { return "cloudflare" }

type cfError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type cfResultInfo struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	Count      int `json:"count"`
	TotalCount int `json:"total_count"`
	TotalPages int `json:"total_pages"`
}

type cfEnvelope[T any] struct {
	Success    bool         `json:"success"`
	Errors     []cfError    `json:"errors"`
	Result     T            `json:"result"`
	ResultInfo cfResultInfo `json:"result_info"`
}

type cfZone struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

type cfDNSRecord struct {
	ID      string `json:"id,omitempty"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     uint32 `json:"ttl"`
	Comment string `json:"comment,omitempty"`
}

type cfTokenVerify struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

func (c *CloudflareProvider) VerifyToken(ctx context.Context) (string, error) {
	var env cfEnvelope[cfTokenVerify]
	if err := c.doJSON(ctx, http.MethodGet, "/user/tokens/verify", nil, &env); err != nil {
		return "", err
	}
	return env.Result.Status, nil
}

func (c *CloudflareProvider) resolveZoneID(ctx context.Context, domain string) (string, error) {
	if c.zoneID != "" {
		return c.zoneID, nil
	}
	norm, err := protocol.NormalizeDomain(domain)
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	if cached, ok := c.zoneCache[norm]; ok {
		c.mu.Unlock()
		return cached, nil
	}
	c.mu.Unlock()

	// Walk up domain labels so subdomains (e.g., notes.example.org) find parent zone example.org
	labels := strings.Split(norm, ".")
	for i := 0; i <= len(labels)-2; i++ {
		candidate := strings.Join(labels[i:], ".")
		path := "/zones?name=" + url.QueryEscape(candidate) + "&status=active"
		var env cfEnvelope[[]cfZone]
		if err := c.doJSON(ctx, http.MethodGet, path, nil, &env); err != nil {
			return "", fmt.Errorf("resolve Cloudflare zone for %s: %w", candidate, err)
		}
		if len(env.Result) > 0 {
			zid := env.Result[0].ID
			c.mu.Lock()
			c.zoneCache[norm] = zid
			c.mu.Unlock()
			return zid, nil
		}
	}
	return "", fmt.Errorf("no active Cloudflare zone found matching %s (set CLOUDFLARE_ZONE_ID if needed)", norm)
}

func (c *CloudflareProvider) ListManagedTXT(ctx context.Context, domain string) ([]Record, QuotaInfo, error) {
	zoneID, err := c.resolveZoneID(ctx, domain)
	if err != nil {
		return nil, QuotaInfo{}, err
	}

	var managed []Record
	totalZoneRecords := 0
	page := 1

	for {
		path := fmt.Sprintf("/zones/%s/dns_records?per_page=100&page=%d", url.PathEscape(zoneID), page)
		var env cfEnvelope[[]cfDNSRecord]
		if err := c.doJSON(ctx, http.MethodGet, path, nil, &env); err != nil {
			return nil, QuotaInfo{}, fmt.Errorf("list Cloudflare DNS records (page %d): %w", page, err)
		}
		if env.ResultInfo.TotalCount > totalZoneRecords {
			totalZoneRecords = env.ResultInfo.TotalCount
		}
		for _, r := range env.Result {
			if !strings.EqualFold(r.Type, "TXT") {
				continue
			}
			if !protocol.IsManagedName(r.Name, domain) {
				continue
			}
			val, err := ParseBindTXTValue(r.Content)
			if err != nil {
				val = r.Content
			}
			managed = append(managed, Record{
				ID:    r.ID,
				Name:  strings.ToLower(strings.TrimSuffix(r.Name, ".")),
				Type:  "TXT",
				TTL:   r.TTL,
				Value: val,
			})
		}
		if env.ResultInfo.TotalPages == 0 || page >= env.ResultInfo.TotalPages {
			break
		}
		page++
		if page > 100 {
			break
		}
	}

	quota := QuotaInfo{
		ProviderName:      c.Name(),
		MaxRecords:        c.maxRecords,
		CurrentZoneTotal:  totalZoneRecords,
		ManagedCount:      len(managed),
		MaxTXTRecordBytes: DefaultCloudflareMaxTXTLength,
	}
	return managed, quota, nil
}

func (c *CloudflareProvider) CreateTXT(ctx context.Context, domain string, rec Record) (Record, error) {
	if err := ValidateManagedRecord(domain, rec); err != nil {
		return Record{}, err
	}
	if len(rec.Value) > DefaultCloudflareMaxTXTLength {
		return Record{}, fmt.Errorf("TXT value length %d exceeds Cloudflare limit %d bytes", len(rec.Value), DefaultCloudflareMaxTXTLength)
	}
	zoneID, err := c.resolveZoneID(ctx, domain)
	if err != nil {
		return Record{}, err
	}
	payload := cfDNSRecord{
		Type:    "TXT",
		Name:    strings.ToLower(strings.TrimSuffix(rec.Name, ".")),
		Content: FormatBindTXTValue(rec.Value),
		TTL:     normalizeCFTTL(rec.TTL),
		Comment: "managed by dnsblog",
	}
	var env cfEnvelope[cfDNSRecord]
	path := fmt.Sprintf("/zones/%s/dns_records", url.PathEscape(zoneID))
	if err := c.doJSON(ctx, http.MethodPost, path, payload, &env); err != nil {
		return Record{}, fmt.Errorf("create Cloudflare TXT %s: %w", rec.Name, err)
	}
	rec.ID = env.Result.ID
	rec.Type = "TXT"
	return rec, nil
}

func (c *CloudflareProvider) UpdateTXT(ctx context.Context, domain string, rec Record) (Record, error) {
	if err := ValidateManagedRecord(domain, rec); err != nil {
		return Record{}, err
	}
	if rec.ID == "" {
		return Record{}, fmt.Errorf("cannot update Cloudflare TXT %s without record ID", rec.Name)
	}
	if len(rec.Value) > DefaultCloudflareMaxTXTLength {
		return Record{}, fmt.Errorf("TXT value length %d exceeds Cloudflare limit %d bytes", len(rec.Value), DefaultCloudflareMaxTXTLength)
	}
	zoneID, err := c.resolveZoneID(ctx, domain)
	if err != nil {
		return Record{}, err
	}
	payload := cfDNSRecord{
		Type:    "TXT",
		Name:    strings.ToLower(strings.TrimSuffix(rec.Name, ".")),
		Content: FormatBindTXTValue(rec.Value),
		TTL:     normalizeCFTTL(rec.TTL),
		Comment: "managed by dnsblog",
	}
	var env cfEnvelope[cfDNSRecord]
	path := fmt.Sprintf("/zones/%s/dns_records/%s", url.PathEscape(zoneID), url.PathEscape(rec.ID))
	if err := c.doJSON(ctx, http.MethodPut, path, payload, &env); err != nil {
		return Record{}, fmt.Errorf("update Cloudflare TXT %s: %w", rec.Name, err)
	}
	rec.ID = env.Result.ID
	rec.Type = "TXT"
	return rec, nil
}

func (c *CloudflareProvider) DeleteTXT(ctx context.Context, domain string, rec Record) error {
	if err := ValidateManagedRecord(domain, rec); err != nil {
		return err
	}
	if rec.ID == "" {
		return fmt.Errorf("cannot delete Cloudflare TXT %s without record ID", rec.Name)
	}
	zoneID, err := c.resolveZoneID(ctx, domain)
	if err != nil {
		return err
	}
	var env cfEnvelope[map[string]any]
	path := fmt.Sprintf("/zones/%s/dns_records/%s", url.PathEscape(zoneID), url.PathEscape(rec.ID))
	if err := c.doJSON(ctx, http.MethodDelete, path, nil, &env); err != nil {
		return fmt.Errorf("delete Cloudflare TXT %s: %w", rec.Name, err)
	}
	return nil
}

func normalizeCFTTL(ttl uint32) uint32 {
	if ttl == 0 {
		return 1 // Cloudflare "automatic" TTL
	}
	if ttl < 60 && ttl != 1 {
		return 60
	}
	return ttl
}

func (c *CloudflareProvider) doJSON(ctx context.Context, method, path string, body any, out any) error {
	var bodyBytes []byte
	if body != nil {
		var err error
		bodyBytes, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}

	const maxAttempts = 3
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		var reqBody io.Reader
		if bodyBytes != nil {
			reqBody = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reqBody)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("Accept", "application/json")
		if bodyBytes != nil {
			req.Header.Set("Content-Type", "application/json")
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return err
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
		_ = resp.Body.Close()
		if readErr != nil {
			return readErr
		}

		if resp.StatusCode == http.StatusTooManyRequests && attempt < maxAttempts {
			wait := time.Duration(attempt) * 500 * time.Millisecond
			if ra := resp.Header.Get("Retry-After"); ra != "" {
				if secs, err := strconv.Atoi(ra); err == nil && secs > 0 && secs <= 10 {
					wait = time.Duration(secs) * time.Second
				}
			}
			select {
			case <-time.After(wait):
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		}

		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("cloudflare HTTP %d: invalid JSON response", resp.StatusCode)
		}

		var meta struct {
			Success bool      `json:"success"`
			Errors  []cfError `json:"errors"`
		}
		_ = json.Unmarshal(raw, &meta)
		if resp.StatusCode >= 400 || !meta.Success {
			if len(meta.Errors) > 0 {
				var msgs []string
				for _, e := range meta.Errors {
					msgs = append(msgs, fmt.Sprintf("[%d] %s", e.Code, e.Message))
				}
				return fmt.Errorf("cloudflare API error (HTTP %d): %s", resp.StatusCode, strings.Join(msgs, "; "))
			}
			return fmt.Errorf("cloudflare API returned HTTP %d", resp.StatusCode)
		}
		return nil
	}
	return fmt.Errorf("cloudflare API request failed after retries")
}
