package dnsclient

import (
	"context"
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

func TestLookupTXTMultiStringAndTCPFallback(t *testing.T) {
	srv, err := NewTestServer()
	if err != nil {
		t.Fatalf("NewTestServer: %v", err)
	}
	defer srv.Close()

	longVal := "v=dnsblog/1;i=0;p=0/1;d=" + strings.Repeat("AbCdEf0123", 90)
	srv.SetTXT("c0.post1._post._blog.example.org", 86400, longVal)
	srv.SetADFlag(true)

	client := NewClient(srv.Addr())
	res, err := client.LookupTXT(context.Background(), "c0.post1._post._blog.example.org")
	if err != nil {
		t.Fatalf("LookupTXT UDP: %v", err)
	}
	if res.UsedTCP {
		t.Fatalf("expected EDNS0 1232-byte UDP to succeed without TCP fallback")
	}
	if !res.AuthenticatedData {
		t.Fatalf("expected AD flag to be true")
	}
	if len(res.Records) != 1 || res.Records[0].Value != longVal {
		t.Fatalf("unexpected TXT result: %+v", res.Records)
	}
	if len(res.Records[0].Strings) < 4 {
		t.Fatalf("expected multi-string TXT splitting into >=4 strings, got %d", len(res.Records[0].Strings))
	}

	// Now force truncation on UDP by lowering server's UDP limit to 512 bytes.
	srv.SetMaxUDPPayload(512)
	srv.ResetQueryLog()

	resTCP, err := client.LookupTXT(context.Background(), "c0.post1._post._blog.example.org")
	if err != nil {
		t.Fatalf("LookupTXT TCP fallback: %v", err)
	}
	if !resTCP.UsedTCP {
		t.Fatalf("expected automatic TCP fallback when UDP response is truncated")
	}
	if len(resTCP.Records) != 1 || resTCP.Records[0].Value != longVal {
		t.Fatalf("TCP fallback returned wrong value")
	}
	log := srv.QueryLog()
	if len(log) != 2 || log[0].IsTCP || !log[1].IsTCP {
		t.Fatalf("expected UDP attempt followed by TCP retry, got %+v", log)
	}
}

func TestLookupTXTNXDomain(t *testing.T) {
	srv, err := NewTestServer()
	if err != nil {
		t.Fatalf("NewTestServer: %v", err)
	}
	defer srv.Close()

	client := NewClient(srv.Addr())
	_, err = client.LookupTXT(context.Background(), "missing._blog.example.org")
	if err == nil {
		t.Fatal("expected error for NXDOMAIN")
	}
	if !IsNXDomain(err) {
		t.Fatalf("expected IsNXDomain(err)==true, got %v", err)
	}
}

func TestLookupTXTTimeout(t *testing.T) {
	srv, err := NewTestServer()
	if err != nil {
		t.Fatalf("NewTestServer: %v", err)
	}
	defer srv.Close()

	srv.SetDropUDP(true)
	client := NewClient(srv.Addr())
	client.Timeout = 120 * time.Millisecond

	start := time.Now()
	_, err = client.LookupTXT(context.Background(), "_blog.example.org")
	if err == nil {
		t.Fatal("expected timeout error when UDP packets are dropped")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("timeout took too long: %v", time.Since(start))
	}
}

func TestMalformedDNSResponses(t *testing.T) {
	cases := []struct {
		name string
		resp func(query []byte) []byte
	}{
		{
			name: "short garbage",
			resp: func(_ []byte) []byte { return []byte{0x01, 0x02, 0x03} },
		},
		{
			name: "wrong transaction ID",
			resp: func(q []byte) []byte {
				r := make([]byte, len(q))
				copy(r, q)
				r[0] ^= 0xFF
				r[2] |= 0x80
				return r
			},
		},
		{
			name: "compression pointer loop",
			resp: func(q []byte) []byte {
				// Valid header matching query ID, QR=1, QDCOUNT=1, name is self-pointing 0xC0 0x0C
				pkt := make([]byte, 18)
				copy(pkt[0:2], q[0:2])
				binary.BigEndian.PutUint16(pkt[2:4], 0x8180)
				binary.BigEndian.PutUint16(pkt[4:6], 1)
				pkt[12] = 0xC0
				pkt[13] = 0x0C
				binary.BigEndian.PutUint16(pkt[14:16], TypeTXT)
				binary.BigEndian.PutUint16(pkt[16:18], ClassIN)
				return pkt
			},
		},
		{
			name: "truncated TXT character string",
			resp: func(q []byte) []byte {
				req, _ := ParseMessage(q)
				resp := Message{
					Header: Header{ID: req.Header.ID, QR: true, AA: true},
					Questions: []Question{{
						Name:  req.Questions[0].Name,
						Type:  TypeTXT,
						Class: ClassIN,
					}},
					Answers: []ResourceRecord{{
						Name:  req.Questions[0].Name,
						Type:  TypeTXT,
						Class: ClassIN,
						TTL:   60,
						RData: []byte{20, 'a', 'b', 'c'}, // claims 20 bytes, only 3 present
					}},
				}
				w, _ := MarshalMessage(resp)
				return w
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, err := NewTestServer()
			if err != nil {
				t.Fatalf("NewTestServer: %v", err)
			}
			defer srv.Close()

			srv.SetRawOverride(func(query []byte, _ bool) ([]byte, bool) {
				return tc.resp(query), true
			})

			client := NewClient(srv.Addr())
			client.Timeout = 500 * time.Millisecond
			if _, err := client.LookupTXT(context.Background(), "_blog.example.org"); err == nil {
				t.Fatalf("expected error for malformed response %q", tc.name)
			}
		})
	}
}

func TestOversizedTCPResponseRejected(t *testing.T) {
	srv, err := NewTestServer()
	if err != nil {
		t.Fatalf("NewTestServer: %v", err)
	}
	defer srv.Close()

	srv.SetTXT("_blog.example.org", 60, strings.Repeat("A", 4000))
	client := NewClient(srv.Addr())
	client.ForceTCP = true
	client.MaxResponseBytes = 512

	if _, err := client.LookupTXT(context.Background(), "_blog.example.org"); err == nil {
		t.Fatal("expected oversized TCP response to be rejected")
	}
}

func TestNormalizeResolverAddr(t *testing.T) {
	if got := NormalizeResolverAddr("1.1.1.1"); got != "1.1.1.1:53" {
		t.Fatalf("got %q", got)
	}
	if got := NormalizeResolverAddr("127.0.0.1:5353"); got != "127.0.0.1:5353" {
		t.Fatalf("got %q", got)
	}
	if got := NormalizeResolverAddr("2606:4700:4700::1111"); got != "[2606:4700:4700::1111]:53" {
		t.Fatalf("got %q", got)
	}
}
