package dnsclient

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/drawmeanelephant/dnsblog/internal/protocol"
)

type ServerRecord struct {
	Name  string
	TTL   uint32
	Value string
}

type QueryEvent struct {
	Name  string
	IsTCP bool
	At    time.Time
}

type TestServer struct {
	mu                   sync.RWMutex
	records              map[string][]ServerRecord
	queries              []QueryEvent
	shuffleRRSets        bool
	maxUDPPayload        int
	setAuthenticatedData bool
	delay                time.Duration
	dropUDP              bool
	rawOverride          func(query []byte, isTCP bool) ([]byte, bool)

	udpConn *net.UDPConn
	tcpLn   net.Listener
	addr    string
	closed  chan struct{}
	wg      sync.WaitGroup
}

func NewTestServer() (*TestServer, error) {
	var udpConn *net.UDPConn
	var tcpLn net.Listener
	var err error

	for attempt := 0; attempt < 20; attempt++ {
		tcpLn, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			continue
		}
		tcpAddr := tcpLn.Addr().(*net.TCPAddr)
		udpConn, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: tcpAddr.Port})
		if err == nil {
			break
		}
		_ = tcpLn.Close()
		tcpLn = nil
	}
	if tcpLn == nil || udpConn == nil {
		return nil, fmt.Errorf("bind local DNS test server (UDP+TCP same port): %w", err)
	}

	s := &TestServer{
		records:       make(map[string][]ServerRecord),
		maxUDPPayload: 1232,
		udpConn:       udpConn,
		tcpLn:         tcpLn,
		addr:          tcpLn.Addr().String(),
		closed:        make(chan struct{}),
	}

	s.wg.Add(2)
	go s.serveUDP()
	go s.serveTCP()
	return s, nil
}

func (s *TestServer) SetShuffleRRSets(v bool) {
	s.mu.Lock()
	s.shuffleRRSets = v
	s.mu.Unlock()
}

func (s *TestServer) SetMaxUDPPayload(n int) {
	s.mu.Lock()
	s.maxUDPPayload = n
	s.mu.Unlock()
}

func (s *TestServer) SetADFlag(v bool) {
	s.mu.Lock()
	s.setAuthenticatedData = v
	s.mu.Unlock()
}

func (s *TestServer) SetDelay(d time.Duration) {
	s.mu.Lock()
	s.delay = d
	s.mu.Unlock()
}

func (s *TestServer) SetDropUDP(v bool) {
	s.mu.Lock()
	s.dropUDP = v
	s.mu.Unlock()
}

func (s *TestServer) SetRawOverride(fn func(query []byte, isTCP bool) ([]byte, bool)) {
	s.mu.Lock()
	s.rawOverride = fn
	s.mu.Unlock()
}

func (s *TestServer) Addr() string {
	return s.addr
}

func (s *TestServer) Close() error {
	select {
	case <-s.closed:
		return nil
	default:
		close(s.closed)
	}
	_ = s.udpConn.Close()
	_ = s.tcpLn.Close()
	s.wg.Wait()
	return nil
}

func (s *TestServer) SetTXT(name string, ttl uint32, values ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := normalizeRecordKey(name)
	if len(values) == 0 {
		delete(s.records, key)
		return
	}
	recs := make([]ServerRecord, 0, len(values))
	for _, v := range values {
		recs = append(recs, ServerRecord{Name: key, TTL: ttl, Value: v})
	}
	s.records[key] = recs
}

func (s *TestServer) AddTXT(name string, ttl uint32, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := normalizeRecordKey(name)
	s.records[key] = append(s.records[key], ServerRecord{Name: key, TTL: ttl, Value: value})
}

func (s *TestServer) DeleteName(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.records, normalizeRecordKey(name))
}

func (s *TestServer) ReplaceAll(recs []ServerRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = make(map[string][]ServerRecord)
	for _, r := range recs {
		key := normalizeRecordKey(r.Name)
		s.records[key] = append(s.records[key], ServerRecord{
			Name:  key,
			TTL:   r.TTL,
			Value: r.Value,
		})
	}
}

func (s *TestServer) QueryLog() []QueryEvent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]QueryEvent, len(s.queries))
	copy(out, s.queries)
	return out
}

func (s *TestServer) ResetQueryLog() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queries = nil
}

func normalizeRecordKey(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

func (s *TestServer) serveUDP() {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, remote, err := s.udpConn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
				continue
			}
		}
		packet := make([]byte, n)
		copy(packet, buf[:n])
		go func(pkt []byte, addr *net.UDPAddr) {
			s.mu.RLock()
			drop := s.dropUDP
			delay := s.delay
			s.mu.RUnlock()
			if delay > 0 {
				select {
				case <-time.After(delay):
				case <-s.closed:
					return
				}
			}
			if drop {
				return
			}
			resp, ok := s.handleQuery(pkt, false)
			if ok && len(resp) > 0 {
				_, _ = s.udpConn.WriteToUDP(resp, addr)
			}
		}(packet, remote)
	}
}

func (s *TestServer) serveTCP() {
	defer s.wg.Done()
	for {
		conn, err := s.tcpLn.Accept()
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
				continue
			}
		}
		go s.handleTCPConn(conn)
	}
}

func (s *TestServer) handleTCPConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	qLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if qLen == 0 || qLen > 65535 {
		return
	}
	pkt := make([]byte, qLen)
	if _, err := io.ReadFull(conn, pkt); err != nil {
		return
	}
	s.mu.RLock()
	delay := s.delay
	s.mu.RUnlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-s.closed:
			return
		}
	}
	resp, ok := s.handleQuery(pkt, true)
	if !ok || len(resp) == 0 {
		return
	}
	framed := make([]byte, 2+len(resp))
	binary.BigEndian.PutUint16(framed[0:2], uint16(len(resp)))
	copy(framed[2:], resp)
	_, _ = conn.Write(framed)
}

func (s *TestServer) handleQuery(raw []byte, isTCP bool) ([]byte, bool) {
	s.mu.RLock()
	override := s.rawOverride
	s.mu.RUnlock()
	if override != nil {
		if resp, handled := override(raw, isTCP); handled {
			return resp, true
		}
	}

	req, err := ParseMessage(raw)
	if err != nil || len(req.Questions) == 0 {
		return nil, false
	}
	q := req.Questions[0]
	qname := normalizeRecordKey(q.Name)

	s.mu.Lock()
	s.queries = append(s.queries, QueryEvent{Name: qname, IsTCP: isTCP, At: time.Now()})
	recs := append([]ServerRecord(nil), s.records[qname]...)
	shuffle := s.shuffleRRSets
	maxUDP := s.maxUDPPayload
	adFlag := s.setAuthenticatedData
	s.mu.Unlock()

	if shuffle && len(recs) > 1 {
		for i, j := 0, len(recs)-1; i < j; i, j = i+1, j-1 {
			recs[i], recs[j] = recs[j], recs[i]
		}
	}

	clientUDPMax := 512
	for _, add := range req.Additionals {
		if add.Type == TypeOPT && int(add.Class) > clientUDPMax {
			clientUDPMax = int(add.Class)
		}
	}
	if maxUDP > 0 && maxUDP < clientUDPMax {
		clientUDPMax = maxUDP
	}

	resp := Message{
		Header: Header{
			ID: req.Header.ID,
			QR: true,
			AA: true,
			RD: req.Header.RD,
			RA: true,
			AD: adFlag,
		},
		Questions: []Question{q},
	}

	if len(recs) == 0 {
		resp.Header.RCode = RCodeNXDomain
	} else if q.Type == TypeTXT {
		for _, r := range recs {
			resp.Answers = append(resp.Answers, ResourceRecord{
				Name:       qname,
				Type:       TypeTXT,
				Class:      ClassIN,
				TTL:        r.TTL,
				TXTStrings: protocol.SplitTXTStrings(r.Value, protocol.MaxTXTStringLen),
			})
		}
	}

	wire, err := MarshalMessage(resp)
	if err != nil {
		return nil, false
	}
	if !isTCP && len(wire) > clientUDPMax {
		trunc := resp
		trunc.Header.TC = true
		trunc.Answers = nil
		wire, err = MarshalMessage(trunc)
		if err != nil {
			return nil, false
		}
	}
	return wire, true
}
