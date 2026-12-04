package provider

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/drawmeanelephant/dnsblog/internal/dnsclient"
	"github.com/drawmeanelephant/dnsblog/internal/protocol"
)

var (
	ErrQuotaExceeded = errors.New("provider DNS record quota exceeded")
	ErrInjectedFault = errors.New("injected provider failure")
)

type MockOp struct {
	Action ChangeAction
	Name   string
	Value  string
}

type MockProvider struct {
	mu           sync.Mutex
	records      map[string]Record
	nextID       int
	MaxRecords   int
	FailAfterOps int
	opCount      int
	ops          []MockOp
	server       *dnsclient.TestServer
}

func NewMockProvider(server *dnsclient.TestServer) *MockProvider {
	return &MockProvider{
		records: make(map[string]Record),
		server:  server,
	}
}

func (m *MockProvider) Name() string { return "mock" }

func (m *MockProvider) SeedUnmanagedRecord(rec Record) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextID++
	rec.ID = fmt.Sprintf("mock-%d", m.nextID)
	rec.Name = strings.ToLower(strings.TrimSuffix(rec.Name, "."))
	if rec.Type == "" {
		rec.Type = "TXT"
	}
	m.records[rec.ID] = rec
	m.syncServerLocked()
}

func (m *MockProvider) AllRecords() []Record {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Record, 0, len(m.records))
	for _, r := range m.records {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (m *MockProvider) OpLog() []MockOp {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]MockOp, len(m.ops))
	copy(out, m.ops)
	return out
}

func (m *MockProvider) ResetFault() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.FailAfterOps = 0
	m.opCount = 0
}

func (m *MockProvider) ListManagedTXT(_ context.Context, domain string) ([]Record, QuotaInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var managed []Record
	for _, r := range m.records {
		if strings.EqualFold(r.Type, "TXT") && protocol.IsManagedName(r.Name, domain) {
			managed = append(managed, r)
		}
	}
	sort.Slice(managed, func(i, j int) bool {
		if managed[i].Name != managed[j].Name {
			return managed[i].Name < managed[j].Name
		}
		return managed[i].Value < managed[j].Value
	})
	quota := QuotaInfo{
		ProviderName:      m.Name(),
		MaxRecords:        m.MaxRecords,
		CurrentZoneTotal:  len(m.records),
		ManagedCount:      len(managed),
		MaxTXTRecordBytes: 2048,
	}
	return managed, quota, nil
}

func (m *MockProvider) CreateTXT(_ context.Context, domain string, rec Record) (Record, error) {
	if err := ValidateManagedRecord(domain, rec); err != nil {
		return Record{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkFaultLocked(); err != nil {
		return Record{}, err
	}
	if m.MaxRecords > 0 && len(m.records) >= m.MaxRecords {
		return Record{}, fmt.Errorf("%w: %d/%d records", ErrQuotaExceeded, len(m.records), m.MaxRecords)
	}
	m.nextID++
	rec.ID = fmt.Sprintf("mock-%d", m.nextID)
	rec.Name = strings.ToLower(strings.TrimSuffix(rec.Name, "."))
	rec.Type = "TXT"
	m.records[rec.ID] = rec
	m.ops = append(m.ops, MockOp{Action: ActionCreate, Name: rec.Name, Value: rec.Value})
	m.syncServerLocked()
	return rec, nil
}

func (m *MockProvider) UpdateTXT(_ context.Context, domain string, rec Record) (Record, error) {
	if err := ValidateManagedRecord(domain, rec); err != nil {
		return Record{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkFaultLocked(); err != nil {
		return Record{}, err
	}
	if _, ok := m.records[rec.ID]; !ok {
		return Record{}, fmt.Errorf("mock record %q not found", rec.ID)
	}
	rec.Name = strings.ToLower(strings.TrimSuffix(rec.Name, "."))
	rec.Type = "TXT"
	m.records[rec.ID] = rec
	m.ops = append(m.ops, MockOp{Action: ActionUpdate, Name: rec.Name, Value: rec.Value})
	m.syncServerLocked()
	return rec, nil
}

func (m *MockProvider) DeleteTXT(_ context.Context, domain string, rec Record) error {
	if err := ValidateManagedRecord(domain, rec); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkFaultLocked(); err != nil {
		return err
	}
	if _, ok := m.records[rec.ID]; !ok {
		return fmt.Errorf("mock record %q not found", rec.ID)
	}
	delete(m.records, rec.ID)
	m.ops = append(m.ops, MockOp{Action: ActionDelete, Name: rec.Name, Value: rec.Value})
	m.syncServerLocked()
	return nil
}

func (m *MockProvider) checkFaultLocked() error {
	m.opCount++
	if m.FailAfterOps > 0 && m.opCount > m.FailAfterOps {
		return fmt.Errorf("%w after %d operations", ErrInjectedFault, m.FailAfterOps)
	}
	return nil
}

func (m *MockProvider) syncServerLocked() {
	if m.server == nil {
		return
	}
	srvRecs := make([]dnsclient.ServerRecord, 0, len(m.records))
	for _, r := range m.records {
		if strings.EqualFold(r.Type, "TXT") {
			srvRecs = append(srvRecs, dnsclient.ServerRecord{
				Name:  r.Name,
				TTL:   r.TTL,
				Value: r.Value,
			})
		}
	}
	m.server.ReplaceAll(srvRecs)
}
