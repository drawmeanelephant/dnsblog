package dnsclient

import (
	"encoding/binary"
	"fmt"
	"strings"
)

const (
	TypeTXT uint16 = 16
	TypeOPT uint16 = 41

	ClassIN uint16 = 1

	RCodeNoError  uint8 = 0
	RCodeFormErr  uint8 = 1
	RCodeServFail uint8 = 2
	RCodeNXDomain uint8 = 3
	RCodeNotImp   uint8 = 4
	RCodeRefused  uint8 = 5

	flagQR uint16 = 1 << 15
	flagAA uint16 = 1 << 10
	flagTC uint16 = 1 << 9
	flagRD uint16 = 1 << 8
	flagRA uint16 = 1 << 7
	flagAD uint16 = 1 << 5

	ednsDOBit uint32 = 1 << 15
)

type Header struct {
	ID      uint16
	QR      bool
	Opcode  uint8
	AA      bool
	TC      bool
	RD      bool
	RA      bool
	AD      bool
	RCode   uint8
	QDCount uint16
	ANCount uint16
	NSCount uint16
	ARCount uint16
}

type Question struct {
	Name  string
	Type  uint16
	Class uint16
}

type ResourceRecord struct {
	Name       string
	Type       uint16
	Class      uint16
	TTL        uint32
	RData      []byte
	TXTStrings []string
}

type Message struct {
	Header      Header
	Questions   []Question
	Answers     []ResourceRecord
	Authorities []ResourceRecord
	Additionals []ResourceRecord
}

func RCodeName(rcode uint8) string {
	switch rcode {
	case RCodeNoError:
		return "NOERROR"
	case RCodeFormErr:
		return "FORMERR"
	case RCodeServFail:
		return "SERVFAIL"
	case RCodeNXDomain:
		return "NXDOMAIN"
	case RCodeNotImp:
		return "NOTIMP"
	case RCodeRefused:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE(%d)", rcode)
	}
}

func BuildTXTQuery(id uint16, name string, ednsUDPSize uint16, dnssecOK bool) ([]byte, error) {
	msg := Message{
		Header: Header{
			ID: id,
			RD: true,
		},
		Questions: []Question{{
			Name:  name,
			Type:  TypeTXT,
			Class: ClassIN,
		}},
	}
	if ednsUDPSize > 0 {
		var ttl uint32
		if dnssecOK {
			ttl |= ednsDOBit
		}
		msg.Additionals = []ResourceRecord{{
			Name:  "",
			Type:  TypeOPT,
			Class: ednsUDPSize,
			TTL:   ttl,
		}}
	}
	return MarshalMessage(msg)
}

func MarshalMessage(msg Message) ([]byte, error) {
	var buf []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], msg.Header.ID)

	var flags uint16
	if msg.Header.QR {
		flags |= flagQR
	}
	flags |= uint16(msg.Header.Opcode&0x0F) << 11
	if msg.Header.AA {
		flags |= flagAA
	}
	if msg.Header.TC {
		flags |= flagTC
	}
	if msg.Header.RD {
		flags |= flagRD
	}
	if msg.Header.RA {
		flags |= flagRA
	}
	if msg.Header.AD {
		flags |= flagAD
	}
	flags |= uint16(msg.Header.RCode & 0x0F)

	binary.BigEndian.PutUint16(hdr[2:4], flags)
	binary.BigEndian.PutUint16(hdr[4:6], uint16(len(msg.Questions)))
	binary.BigEndian.PutUint16(hdr[6:8], uint16(len(msg.Answers)))
	binary.BigEndian.PutUint16(hdr[8:10], uint16(len(msg.Authorities)))
	binary.BigEndian.PutUint16(hdr[10:12], uint16(len(msg.Additionals)))
	buf = append(buf, hdr...)

	for _, q := range msg.Questions {
		encodedName, err := encodeName(q.Name)
		if err != nil {
			return nil, err
		}
		buf = append(buf, encodedName...)
		buf = binary.BigEndian.AppendUint16(buf, q.Type)
		buf = binary.BigEndian.AppendUint16(buf, q.Class)
	}

	writeRRs := func(rrs []ResourceRecord) error {
		for _, rr := range rrs {
			encodedName, err := encodeName(rr.Name)
			if err != nil {
				return err
			}
			rdata := rr.RData
			if rr.Type == TypeTXT && len(rdata) == 0 && len(rr.TXTStrings) > 0 {
				rdata, err = EncodeTXTRData(rr.TXTStrings)
				if err != nil {
					return err
				}
			}
			if len(rdata) > 65535 {
				return fmt.Errorf("RDATA length %d exceeds 65535", len(rdata))
			}
			buf = append(buf, encodedName...)
			buf = binary.BigEndian.AppendUint16(buf, rr.Type)
			buf = binary.BigEndian.AppendUint16(buf, rr.Class)
			buf = binary.BigEndian.AppendUint32(buf, rr.TTL)
			buf = binary.BigEndian.AppendUint16(buf, uint16(len(rdata)))
			buf = append(buf, rdata...)
		}
		return nil
	}

	if err := writeRRs(msg.Answers); err != nil {
		return nil, err
	}
	if err := writeRRs(msg.Authorities); err != nil {
		return nil, err
	}
	if err := writeRRs(msg.Additionals); err != nil {
		return nil, err
	}
	return buf, nil
}

func EncodeTXTRData(strs []string) ([]byte, error) {
	if len(strs) == 0 {
		return []byte{0}, nil
	}
	var out []byte
	for _, s := range strs {
		if len(s) > 255 {
			return nil, fmt.Errorf("TXT character-string length %d exceeds 255 bytes", len(s))
		}
		out = append(out, byte(len(s)))
		out = append(out, s...)
	}
	return out, nil
}

func DecodeTXTRData(rdata []byte) ([]string, error) {
	if len(rdata) == 0 {
		return nil, fmt.Errorf("empty TXT RDATA")
	}
	var out []string
	offset := 0
	for offset < len(rdata) {
		segLen := int(rdata[offset])
		offset++
		if offset+segLen > len(rdata) {
			return nil, fmt.Errorf("truncated TXT character-string: need %d bytes, have %d", segLen, len(rdata)-offset)
		}
		out = append(out, string(rdata[offset:offset+segLen]))
		offset += segLen
	}
	return out, nil
}

func ParseMessage(raw []byte) (Message, error) {
	if len(raw) < 12 {
		return Message{}, fmt.Errorf("DNS message too short: %d bytes", len(raw))
	}
	flags := binary.BigEndian.Uint16(raw[2:4])
	hdr := Header{
		ID:      binary.BigEndian.Uint16(raw[0:2]),
		QR:      flags&flagQR != 0,
		Opcode:  uint8((flags >> 11) & 0x0F),
		AA:      flags&flagAA != 0,
		TC:      flags&flagTC != 0,
		RD:      flags&flagRD != 0,
		RA:      flags&flagRA != 0,
		AD:      flags&flagAD != 0,
		RCode:   uint8(flags & 0x0F),
		QDCount: binary.BigEndian.Uint16(raw[4:6]),
		ANCount: binary.BigEndian.Uint16(raw[6:8]),
		NSCount: binary.BigEndian.Uint16(raw[8:10]),
		ARCount: binary.BigEndian.Uint16(raw[10:12]),
	}

	offset := 12
	msg := Message{Header: hdr}

	if hdr.QDCount > 64 {
		return Message{}, fmt.Errorf("excessive question count %d", hdr.QDCount)
	}
	for i := 0; i < int(hdr.QDCount); i++ {
		name, next, err := decodeName(raw, offset)
		if err != nil {
			return Message{}, fmt.Errorf("question %d name: %w", i, err)
		}
		if next+4 > len(raw) {
			return Message{}, fmt.Errorf("truncated question %d", i)
		}
		q := Question{
			Name:  name,
			Type:  binary.BigEndian.Uint16(raw[next : next+2]),
			Class: binary.BigEndian.Uint16(raw[next+2 : next+4]),
		}
		offset = next + 4
		msg.Questions = append(msg.Questions, q)
	}

	parseRRs := func(count uint16, section string) ([]ResourceRecord, error) {
		if count > 512 {
			return nil, fmt.Errorf("excessive %s RR count %d", section, count)
		}
		out := make([]ResourceRecord, 0, count)
		for i := 0; i < int(count); i++ {
			name, next, err := decodeName(raw, offset)
			if err != nil {
				return nil, fmt.Errorf("%s RR %d name: %w", section, i, err)
			}
			if next+10 > len(raw) {
				return nil, fmt.Errorf("truncated %s RR %d header", section, i)
			}
			rrType := binary.BigEndian.Uint16(raw[next : next+2])
			rrClass := binary.BigEndian.Uint16(raw[next+2 : next+4])
			rrTTL := binary.BigEndian.Uint32(raw[next+4 : next+8])
			rdLen := int(binary.BigEndian.Uint16(raw[next+8 : next+10]))
			dataStart := next + 10
			if dataStart+rdLen > len(raw) {
				return nil, fmt.Errorf("truncated %s RR %d RDATA: need %d bytes, have %d", section, i, rdLen, len(raw)-dataStart)
			}
			rdata := make([]byte, rdLen)
			copy(rdata, raw[dataStart:dataStart+rdLen])
			rr := ResourceRecord{
				Name:  name,
				Type:  rrType,
				Class: rrClass,
				TTL:   rrTTL,
				RData: rdata,
			}
			if rrType == TypeTXT {
				strs, err := DecodeTXTRData(rdata)
				if err != nil {
					return nil, fmt.Errorf("%s RR %d TXT: %w", section, i, err)
				}
				rr.TXTStrings = strs
			}
			out = append(out, rr)
			offset = dataStart + rdLen
		}
		return out, nil
	}

	var err error
	if msg.Answers, err = parseRRs(hdr.ANCount, "answer"); err != nil {
		return Message{}, err
	}
	if msg.Authorities, err = parseRRs(hdr.NSCount, "authority"); err != nil {
		return Message{}, err
	}
	if msg.Additionals, err = parseRRs(hdr.ARCount, "additional"); err != nil {
		return Message{}, err
	}

	return msg, nil
}

func encodeName(name string) ([]byte, error) {
	trimmed := strings.TrimSuffix(strings.TrimSpace(name), ".")
	if trimmed == "" {
		return []byte{0}, nil
	}
	if len(trimmed) > 253 {
		return nil, fmt.Errorf("DNS name %q exceeds 253 bytes", name)
	}
	labels := strings.Split(trimmed, ".")
	var out []byte
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return nil, fmt.Errorf("invalid DNS label %q in %q", lbl, name)
		}
		out = append(out, byte(len(lbl)))
		out = append(out, lbl...)
	}
	out = append(out, 0)
	return out, nil
}

func decodeName(raw []byte, start int) (string, int, error) {
	const maxJumps = 16
	var labels []string
	offset := start
	nextOffset := -1
	jumps := 0
	totalLen := 0

	for {
		if offset >= len(raw) {
			return "", 0, fmt.Errorf("name overflows DNS packet at offset %d", offset)
		}
		b := raw[offset]
		if b == 0 {
			if nextOffset < 0 {
				nextOffset = offset + 1
			}
			break
		}
		switch b & 0xC0 {
		case 0xC0:
			if offset+1 >= len(raw) {
				return "", 0, fmt.Errorf("truncated compression pointer at offset %d", offset)
			}
			ptr := int(binary.BigEndian.Uint16(raw[offset:offset+2]) & 0x3FFF)
			if ptr >= len(raw) {
				return "", 0, fmt.Errorf("compression pointer %d out of bounds (packet len %d)", ptr, len(raw))
			}
			if ptr >= offset {
				return "", 0, fmt.Errorf("forward/self compression pointer %d >= %d", ptr, offset)
			}
			if nextOffset < 0 {
				nextOffset = offset + 2
			}
			offset = ptr
			jumps++
			if jumps > maxJumps {
				return "", 0, fmt.Errorf("too many DNS name compression jumps")
			}
		case 0x00:
			lblLen := int(b)
			offset++
			if offset+lblLen > len(raw) {
				return "", 0, fmt.Errorf("truncated label of length %d at offset %d", lblLen, offset)
			}
			totalLen += lblLen + 1
			if totalLen > 255 {
				return "", 0, fmt.Errorf("decoded DNS name exceeds 255 bytes")
			}
			labels = append(labels, string(raw[offset:offset+lblLen]))
			offset += lblLen
		default:
			return "", 0, fmt.Errorf("unsupported label type bits 0x%02x at offset %d", b, offset)
		}
	}
	return strings.ToLower(strings.Join(labels, ".")), nextOffset, nil
}
