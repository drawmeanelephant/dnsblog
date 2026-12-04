package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/drawmeanelephant/dnsblog/internal/protocol"
)

type Record struct {
	ID    string `json:"id,omitempty"`
	Name  string `json:"name"`
	Type  string `json:"type"`
	TTL   uint32 `json:"ttl"`
	Value string `json:"value"`
}

type QuotaInfo struct {
	ProviderName      string `json:"provider"`
	MaxRecords        int    `json:"max_records,omitempty"`
	CurrentZoneTotal  int    `json:"current_zone_total"`
	ManagedCount      int    `json:"managed_count"`
	MaxTXTRecordBytes int    `json:"max_txt_record_bytes,omitempty"`
}

type Provider interface {
	Name() string
	ListManagedTXT(ctx context.Context, domain string) ([]Record, QuotaInfo, error)
	CreateTXT(ctx context.Context, domain string, rec Record) (Record, error)
	UpdateTXT(ctx context.Context, domain string, rec Record) (Record, error)
	DeleteTXT(ctx context.Context, domain string, rec Record) error
}

type ChangeAction string

const (
	ActionCreate ChangeAction = "create"
	ActionUpdate ChangeAction = "update"
	ActionDelete ChangeAction = "delete"
)

type PublishPhase int

const (
	PhaseChunks     PublishPhase = 1
	PhaseManifest   PublishPhase = 2
	PhaseBlogMeta   PublishPhase = 3
	PhaseIndexPages PublishPhase = 4
	PhaseIndexRoot  PublishPhase = 5
	PhaseLatest     PublishPhase = 6
	PhaseCleanup    PublishPhase = 7
)

func (p PublishPhase) String() string {
	switch p {
	case PhaseChunks:
		return "chunks"
	case PhaseManifest:
		return "manifest"
	case PhaseBlogMeta:
		return "blog-meta"
	case PhaseIndexPages:
		return "index-pages"
	case PhaseIndexRoot:
		return "index-root"
	case PhaseLatest:
		return "latest"
	case PhaseCleanup:
		return "cleanup"
	default:
		return fmt.Sprintf("phase-%d", int(p))
	}
}

type Change struct {
	Action   ChangeAction `json:"action"`
	Phase    PublishPhase `json:"phase"`
	Record   Record       `json:"record"`
	Existing *Record      `json:"existing,omitempty"`
}

type QuotaEstimate struct {
	Provider       string `json:"provider"`
	CurrentTotal   int    `json:"current_total"`
	ManagedBefore  int    `json:"managed_before"`
	Creates        int    `json:"creates"`
	Updates        int    `json:"updates"`
	Deletes        int    `json:"deletes"`
	ProjectedTotal int    `json:"projected_total"`
	MaxRecords     int    `json:"max_records,omitempty"`
	ExceedsQuota   bool   `json:"exceeds_quota"`
}

type PublishPlan struct {
	Domain           string        `json:"domain"`
	PostID           string        `json:"post_id"`
	Changes          []Change      `json:"changes"`
	Quota            QuotaEstimate `json:"quota"`
	DestructiveCount int           `json:"destructive_count"`
}

func (p PublishPlan) FormatPreview() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Publish plan for %s (post %s)\n", p.Domain, p.PostID)
	fmt.Fprintf(&b, "Provider: %s | Changes: +%d ~%d -%d\n", p.Quota.Provider, p.Quota.Creates, p.Quota.Updates, p.Quota.Deletes)
	if p.Quota.MaxRecords > 0 {
		fmt.Fprintf(&b, "Quota estimate: %d -> %d / %d DNS records", p.Quota.CurrentTotal, p.Quota.ProjectedTotal, p.Quota.MaxRecords)
		if p.Quota.ExceedsQuota {
			b.WriteString(" [EXCEEDS QUOTA]")
		}
		b.WriteByte('\n')
	} else {
		fmt.Fprintf(&b, "Records estimate: %d -> %d managed records\n", p.Quota.ManagedBefore, p.Quota.ManagedBefore+p.Quota.Creates-p.Quota.Deletes)
	}
	if len(p.Changes) == 0 {
		b.WriteString("No DNS record changes required (already up to date).\n")
		return b.String()
	}
	b.WriteString("\nOrdered operations:\n")
	for i, ch := range p.Changes {
		symbol := "+"
		switch ch.Action {
		case ActionUpdate:
			symbol = "~"
		case ActionDelete:
			symbol = "-"
		}
		previewVal := ch.Record.Value
		if len(previewVal) > 76 {
			previewVal = previewVal[:73] + "..."
		}
		fmt.Fprintf(&b, "  %2d. [%s] %s %-11s %s (TTL %d, %dB)\n      %s\n",
			i+1, symbol, ch.Action, ch.Phase.String(), ch.Record.Name, ch.Record.TTL, len(ch.Record.Value), previewVal)
	}
	return b.String()
}

func ValidateManagedRecord(domain string, rec Record) error {
	if !protocol.IsManagedName(rec.Name, domain) {
		return fmt.Errorf("refusing to touch unmanaged DNS record %q (outside _blog.%s)", rec.Name, domain)
	}
	if rec.Type != "" && !strings.EqualFold(rec.Type, "TXT") {
		return fmt.Errorf("refusing non-TXT record type %q", rec.Type)
	}
	return nil
}
