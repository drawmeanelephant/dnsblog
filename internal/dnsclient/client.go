package dnsclient

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"time"
)

const (
	DefaultTimeout          = 5 * time.Second
	DefaultEDNSUDPSize      = 1232
	DefaultMaxResponseBytes = 64 * 1024
)

type DNSError struct {
	Name     string
	RCode    uint8
	Resolver string
	Err      error
}

func (e *DNSError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("dns query %s via %s: %v", e.Name, e.Resolver, e.Err)
	}
	return fmt.Sprintf("dns query %s via %s returned %s", e.Name, e.Resolver, RCodeName(e.RCode))
}

func (e *DNSError) Unwrap() error { return e.Err }

func IsNXDomain(err error) bool {
	var de *DNSError
	return errors.As(err, &de) && de.RCode == RCodeNXDomain
}

type TXTRecord struct {
	Name    string   `json:"name"`
	TTL     uint32   `json:"ttl"`
	Value   string   `json:"value"`
	Strings []string `json:"strings,omitempty"`
}

type TXTResult struct {
	Records           []TXTRecord
	RCode             uint8
	Truncated         bool
	UsedTCP           bool
	AuthenticatedData bool
	Authoritative     bool
	Resolver          string
	RTT               time.Duration
}

type Client struct {
	Resolvers        []string
	Timeout          time.Duration
	UDPSize          uint16
	MaxResponseBytes int
	ForceTCP         bool
	DisableEDNS0     bool
	DNSSECOK         bool
	queryCount       atomic.Int64
}

func NewClient(resolvers ...string) *Client {
	if len(resolvers) == 0 {
		resolvers = SystemResolvers()
	}
	norm := make([]string, 0, len(resolvers))
	for _, r := range resolvers {
		if n := NormalizeResolverAddr(r); n != "" {
			norm = append(norm, n)
		}
	}
	if len(norm) == 0 {
		norm = DefaultFallbackResolvers()
	}
	return &Client{
		Resolvers:        norm,
		Timeout:          DefaultTimeout,
		UDPSize:          DefaultEDNSUDPSize,
		MaxResponseBytes: DefaultMaxResponseBytes,
		DNSSECOK:         true,
	}
}

func (c *Client) QueryCount() int64 {
	return c.queryCount.Load()
}

func (c *Client) ResetQueryCount() {
	c.queryCount.Store(0)
}

func (c *Client) LookupTXT(ctx context.Context, name string) (TXTResult, error) {
	c.queryCount.Add(1)
	normName := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if normName == "" {
		return TXTResult{}, fmt.Errorf("empty DNS query name")
	}

	resolvers := c.Resolvers
	if len(resolvers) == 0 {
		resolvers = SystemResolvers()
	}

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxResp := c.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = DefaultMaxResponseBytes
	}
	udpSize := c.UDPSize
	if udpSize == 0 {
		udpSize = DefaultEDNSUDPSize
	}
	if c.DisableEDNS0 {
		udpSize = 0
	}

	var lastErr error
	for _, resolver := range resolvers {
		res, err := c.queryResolver(ctx, resolver, normName, timeout, udpSize, maxResp)
		if err == nil {
			return res, nil
		}
		var de *DNSError
		if errors.As(err, &de) && de.RCode == RCodeNXDomain {
			return res, err
		}
		lastErr = err
		if ctx.Err() != nil {
			return TXTResult{}, ctx.Err()
		}
	}
	if lastErr == nil {
		return TXTResult{}, fmt.Errorf("no DNS resolvers configured")
	}
	return TXTResult{}, lastErr
}

func (c *Client) queryResolver(ctx context.Context, resolver, name string, timeout time.Duration, udpSize uint16, maxResp int) (TXTResult, error) {
	start := time.Now()
	txID := randomTXID()
	wireQuery, err := BuildTXTQuery(txID, name, udpSize, c.DNSSECOK)
	if err != nil {
		return TXTResult{}, err
	}

	var resp Message
	usedTCP := false

	if c.ForceTCP {
		usedTCP = true
		resp, err = c.exchangeTCP(ctx, resolver, wireQuery, txID, name, timeout, maxResp)
	} else {
		resp, err = c.exchangeUDP(ctx, resolver, wireQuery, txID, name, timeout, udpSize, maxResp)
		if err == nil && resp.Header.TC {
			usedTCP = true
			resp, err = c.exchangeTCP(ctx, resolver, wireQuery, txID, name, timeout, maxResp)
		}
	}
	if err != nil {
		return TXTResult{Resolver: resolver, UsedTCP: usedTCP, RTT: time.Since(start)}, &DNSError{
			Name:     name,
			Resolver: resolver,
			Err:      err,
		}
	}

	result := TXTResult{
		RCode:             resp.Header.RCode,
		Truncated:         resp.Header.TC,
		UsedTCP:           usedTCP,
		AuthenticatedData: resp.Header.AD,
		Authoritative:     resp.Header.AA,
		Resolver:          resolver,
		RTT:               time.Since(start),
	}

	if resp.Header.RCode != RCodeNoError {
		return result, &DNSError{
			Name:     name,
			RCode:    resp.Header.RCode,
			Resolver: resolver,
		}
	}

	for _, ans := range resp.Answers {
		if ans.Type != TypeTXT || ans.Class != ClassIN {
			continue
		}
		if strings.ToLower(strings.TrimSuffix(ans.Name, ".")) != name {
			continue
		}
		result.Records = append(result.Records, TXTRecord{
			Name:    ans.Name,
			TTL:     ans.TTL,
			Value:   strings.Join(ans.TXTStrings, ""),
			Strings: ans.TXTStrings,
		})
	}
	return result, nil
}

func (c *Client) exchangeUDP(ctx context.Context, resolver string, query []byte, txID uint16, qname string, timeout time.Duration, udpSize uint16, maxResp int) (Message, error) {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "udp", resolver)
	if err != nil {
		return Message{}, err
	}
	defer conn.Close()

	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	if _, err := conn.Write(query); err != nil {
		return Message{}, err
	}

	bufSize := int(udpSize)
	if bufSize < 4096 {
		bufSize = 4096
	}
	if bufSize > maxResp {
		bufSize = maxResp
	}
	buf := make([]byte, bufSize+1)
	n, err := conn.Read(buf)
	if err != nil {
		return Message{}, err
	}
	if n > maxResp {
		return Message{}, fmt.Errorf("UDP response size exceeds limit %d", maxResp)
	}
	msg, err := ParseMessage(buf[:n])
	if err != nil {
		return Message{}, fmt.Errorf("parse UDP response: %w", err)
	}
	if err := validateResponse(msg, txID, qname); err != nil {
		return Message{}, err
	}
	return msg, nil
}

func (c *Client) exchangeTCP(ctx context.Context, resolver string, query []byte, txID uint16, qname string, timeout time.Duration, maxResp int) (Message, error) {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", resolver)
	if err != nil {
		return Message{}, err
	}
	defer conn.Close()

	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	if len(query) > 65535 {
		return Message{}, fmt.Errorf("DNS query too large for TCP")
	}
	framed := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(framed[0:2], uint16(len(query)))
	copy(framed[2:], query)
	if _, err := conn.Write(framed); err != nil {
		return Message{}, err
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return Message{}, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 {
		return Message{}, fmt.Errorf("TCP DNS response length %d too small", respLen)
	}
	if respLen > maxResp {
		return Message{}, fmt.Errorf("TCP DNS response length %d exceeds limit %d", respLen, maxResp)
	}
	respBuf := make([]byte, respLen)
	if _, err := io.ReadFull(conn, respBuf); err != nil {
		return Message{}, err
	}
	msg, err := ParseMessage(respBuf)
	if err != nil {
		return Message{}, fmt.Errorf("parse TCP response: %w", err)
	}
	if err := validateResponse(msg, txID, qname); err != nil {
		return Message{}, err
	}
	return msg, nil
}

func validateResponse(msg Message, txID uint16, qname string) error {
	if msg.Header.ID != txID {
		return fmt.Errorf("DNS response ID mismatch: got 0x%04x, want 0x%04x", msg.Header.ID, txID)
	}
	if !msg.Header.QR {
		return fmt.Errorf("DNS packet is not a response (QR=0)")
	}
	if len(msg.Questions) > 0 {
		respName := strings.ToLower(strings.TrimSuffix(msg.Questions[0].Name, "."))
		if respName != qname {
			return fmt.Errorf("DNS response question %q does not match query %q", respName, qname)
		}
	}
	return nil
}

func randomTXID() uint16 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return uint16(time.Now().UnixNano())
	}
	return binary.BigEndian.Uint16(b[:])
}
