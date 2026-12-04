package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestCloudflareProviderCRUDAndIsolation(t *testing.T) {
	var mu sync.Mutex
	nextID := 10
	records := map[string]cfDNSRecord{
		"unmanaged-1": {ID: "unmanaged-1", Type: "A", Name: "example.org", Content: "192.0.2.1", TTL: 300},
		"unmanaged-2": {ID: "unmanaged-2", Type: "TXT", Name: "example.org", Content: `"v=spf1 -all"`, TTL: 300},
		"managed-1":   {ID: "managed-1", Type: "TXT", Name: "_blog.example.org", Content: `"v=dnsblog/1;title=Old Title"`, TTL: 300},
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-scoped-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":9109,"message":"Invalid access token"}]}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			if r.URL.Query().Get("name") == "example.org" {
				_ = json.NewEncoder(w).Encode(cfEnvelope[[]cfZone]{
					Success: true,
					Result:  []cfZone{{ID: "zone-123", Name: "example.org", Status: "active"}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(cfEnvelope[[]cfZone]{Success: true, Result: nil})

		case r.Method == http.MethodGet && r.URL.Path == "/user/tokens/verify":
			_ = json.NewEncoder(w).Encode(cfEnvelope[cfTokenVerify]{
				Success: true,
				Result:  cfTokenVerify{ID: "tok-1", Status: "active"},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/zones/zone-123/dns_records":
			mu.Lock()
			var list []cfDNSRecord
			for _, rec := range records {
				list = append(list, rec)
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(cfEnvelope[[]cfDNSRecord]{
				Success: true,
				Result:  list,
				ResultInfo: cfResultInfo{
					Page:       1,
					PerPage:    100,
					Count:      len(list),
					TotalCount: len(list),
					TotalPages: 1,
				},
			})

		case r.Method == http.MethodPost && r.URL.Path == "/zones/zone-123/dns_records":
			var req cfDNSRecord
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			nextID++
			req.ID = fmt.Sprintf("cf-%d", nextID)
			records[req.ID] = req
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(cfEnvelope[cfDNSRecord]{Success: true, Result: req})

		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/zones/zone-123/dns_records/"):
			id := strings.TrimPrefix(r.URL.Path, "/zones/zone-123/dns_records/")
			var req cfDNSRecord
			_ = json.NewDecoder(r.Body).Decode(&req)
			req.ID = id
			mu.Lock()
			records[id] = req
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(cfEnvelope[cfDNSRecord]{Success: true, Result: req})

		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/zones/zone-123/dns_records/"):
			id := strings.TrimPrefix(r.URL.Path, "/zones/zone-123/dns_records/")
			mu.Lock()
			delete(records, id)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(cfEnvelope[map[string]any]{Success: true, Result: map[string]any{"id": id}})

		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":404,"message":"not found"}]}`))
		}
	}))
	defer ts.Close()

	cf, err := NewCloudflareProvider(CloudflareConfig{
		APIToken: "test-scoped-token",
		BaseURL:  ts.URL,
	})
	if err != nil {
		t.Fatalf("NewCloudflareProvider: %v", err)
	}
	ctx := context.Background()

	status, err := cf.VerifyToken(ctx)
	if err != nil || status != "active" {
		t.Fatalf("VerifyToken: status=%q err=%v", status, err)
	}

	// List must return ONLY _blog.example.org records, while reporting total zone count = 3
	managed, quota, err := cf.ListManagedTXT(ctx, "example.org")
	if err != nil {
		t.Fatalf("ListManagedTXT: %v", err)
	}
	if len(managed) != 1 || managed[0].Name != "_blog.example.org" {
		t.Fatalf("expected only 1 managed TXT record, got %+v", managed)
	}
	if quota.CurrentZoneTotal != 3 || quota.ManagedCount != 1 {
		t.Fatalf("unexpected quota info: %+v", quota)
	}

	// Refusal to touch unrelated DNS record
	if _, err := cf.CreateTXT(ctx, "example.org", Record{Name: "www.example.org", Type: "TXT", TTL: 300, Value: "bad"}); err == nil {
		t.Fatal("expected CloudflareProvider to refuse unmanaged domain record")
	}

	// Create a multi-string >255 byte chunk TXT record
	longPayload := "v=dnsblog/1;i=0;p=0/1;d=" + strings.Repeat("AbCdEfGh01", 60)
	created, err := cf.CreateTXT(ctx, "example.org", Record{
		Name:  "c0.post1._post._blog.example.org",
		Type:  "TXT",
		TTL:   86400,
		Value: longPayload,
	})
	if err != nil {
		t.Fatalf("CreateTXT long: %v", err)
	}
	if created.ID == "" {
		t.Fatal("expected created record ID")
	}
	// Verify server received multi-quoted RFC 1035 string format
	mu.Lock()
	storedContent := records[created.ID].Content
	mu.Unlock()
	if !strings.Contains(storedContent, `" "`) {
		t.Fatalf("expected Cloudflare >255B TXT to be formatted as multi-quoted strings, got %q", storedContent)
	}

	// Re-list and ensure multi-quoted content decodes identically
	managedAfter, _, err := cf.ListManagedTXT(ctx, "example.org")
	if err != nil {
		t.Fatalf("ListManagedTXT after create: %v", err)
	}
	foundLong := false
	for _, r := range managedAfter {
		if r.ID == created.ID && r.Value == longPayload {
			foundLong = true
		}
	}
	if !foundLong {
		t.Fatalf("multi-string TXT record did not roundtrip cleanly: %+v", managedAfter)
	}

	// Update and Delete
	created.Value = "v=dnsblog/1;i=0;p=0/1;d=updated"
	if _, err := cf.UpdateTXT(ctx, "example.org", created); err != nil {
		t.Fatalf("UpdateTXT: %v", err)
	}
	if err := cf.DeleteTXT(ctx, "example.org", created); err != nil {
		t.Fatalf("DeleteTXT: %v", err)
	}

	// Unmanaged records must still be untouched
	mu.Lock()
	_, okA := records["unmanaged-1"]
	_, okSPF := records["unmanaged-2"]
	mu.Unlock()
	if !okA || !okSPF {
		t.Fatal("unmanaged records in Cloudflare zone were touched!")
	}
}

func TestBindTXTEscapingAndRoundTrip(t *testing.T) {
	raw := "hello \"world\" \\ slash " + strings.Repeat("0123456789", 30)
	formatted := FormatBindTXTValue(raw)
	if !strings.Contains(formatted, `" "`) {
		t.Fatalf("expected >255 byte BIND TXT to split into multiple quoted strings: %s", formatted)
	}
	parsed, err := ParseBindTXTValue(formatted)
	if err != nil {
		t.Fatalf("ParseBindTXTValue: %v", err)
	}
	if parsed != raw {
		t.Fatalf("BIND TXT roundtrip mismatch:\ngot  %q\nwant %q", parsed, raw)
	}
}

func TestCloudflareRateLimitRetryAndPagination(t *testing.T) {
	var mu sync.Mutex
	attempts := 0

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/zones/z1/dns_records" {
			page := r.URL.Query().Get("page")
			if page == "1" {
				mu.Lock()
				attempts++
				cur := attempts
				mu.Unlock()
				if cur == 1 {
					w.Header().Set("Retry-After", "1")
					w.WriteHeader(http.StatusTooManyRequests)
					_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"rate limited"}]}`))
					return
				}
				_ = json.NewEncoder(w).Encode(cfEnvelope[[]cfDNSRecord]{
					Success: true,
					Result: []cfDNSRecord{
						{ID: "r1", Type: "TXT", Name: "_blog.example.org", Content: `"v=dnsblog/1;title=Paged"`, TTL: 300},
					},
					ResultInfo: cfResultInfo{Page: 1, PerPage: 100, Count: 1, TotalCount: 2, TotalPages: 2},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(cfEnvelope[[]cfDNSRecord]{
				Success: true,
				Result: []cfDNSRecord{
					{ID: "r2", Type: "TXT", Name: "_latest._blog.example.org", Content: `"v=dnsblog/1;id=p1;ts=2026-12-03T00:00:00Z;title=Hi;sha256=` + strings.Repeat("a", 64) + `;seq=1"`, TTL: 300},
				},
				ResultInfo: cfResultInfo{Page: 2, PerPage: 100, Count: 1, TotalCount: 2, TotalPages: 2},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	cf, err := NewCloudflareProvider(CloudflareConfig{
		APIToken: "tok",
		ZoneID:   "z1",
		BaseURL:  ts.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	recs, quota, err := cf.ListManagedTXT(context.Background(), "example.org")
	if err != nil {
		t.Fatalf("ListManagedTXT paginated+retry: %v", err)
	}
	if len(recs) != 2 || quota.CurrentZoneTotal != 2 {
		t.Fatalf("expected 2 paginated records, got %+v quota=%+v", recs, quota)
	}
}
