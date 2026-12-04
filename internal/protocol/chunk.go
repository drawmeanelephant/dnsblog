package protocol

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

type CompressionMode string

const (
	CompressAuto CompressionMode = "auto"
	CompressZlib CompressionMode = "zlib"
	CompressNone CompressionMode = "none"
)

type ChunkOptions struct {
	MaxChunkDataSize int
	MaxTXTBytes      int
	Compression      CompressionMode
}

type EncodedChunk struct {
	Index int
	Parts []ChunkPart
}

type EncodedPost struct {
	Encoding       string
	Size           int
	CompressedSize int
	SHA256         string
	Chunks         []EncodedChunk
}

func EncodePostContent(body []byte, opts ChunkOptions) (EncodedPost, error) {
	if !utf8.Valid(body) {
		return EncodedPost{}, fmt.Errorf("post content is not valid UTF-8")
	}
	maxChunkData := opts.MaxChunkDataSize
	if maxChunkData <= 0 {
		maxChunkData = DefaultChunkDataSize
	}
	mode := opts.Compression
	if mode == "" {
		mode = CompressAuto
	}

	sum := sha256.Sum256(body)
	shaHex := hex.EncodeToString(sum[:])

	encoding := EncodingBase64URL
	payload := body

	if mode == CompressAuto || mode == CompressZlib {
		var buf bytes.Buffer
		zw, err := zlib.NewWriterLevel(&buf, zlib.BestCompression)
		if err != nil {
			return EncodedPost{}, fmt.Errorf("init zlib: %w", err)
		}
		if _, err := zw.Write(body); err != nil {
			_ = zw.Close()
			return EncodedPost{}, fmt.Errorf("compress body: %w", err)
		}
		if err := zw.Close(); err != nil {
			return EncodedPost{}, fmt.Errorf("close zlib: %w", err)
		}
		compressed := buf.Bytes()
		if mode == CompressZlib || len(compressed) < len(body) {
			encoding = EncodingZlibBase64URL
			payload = compressed
		}
	}

	b64 := base64.RawURLEncoding.EncodeToString(payload)
	var chunks []EncodedChunk
	if len(b64) > 0 {
		chunkIdx := 0
		for offset := 0; offset < len(b64); offset += maxChunkData {
			end := offset + maxChunkData
			if end > len(b64) {
				end = len(b64)
			}
			slice := b64[offset:end]
			parts, err := splitChunkIntoParts(chunkIdx, slice, opts.MaxTXTBytes)
			if err != nil {
				return EncodedPost{}, err
			}
			chunks = append(chunks, EncodedChunk{Index: chunkIdx, Parts: parts})
			chunkIdx++
		}
	}

	return EncodedPost{
		Encoding:       encoding,
		Size:           len(body),
		CompressedSize: len(payload),
		SHA256:         shaHex,
		Chunks:         chunks,
	}, nil
}

func splitChunkIntoParts(chunkIdx int, data string, maxTXTBytes int) ([]ChunkPart, error) {
	if maxTXTBytes <= 0 {
		return []ChunkPart{{
			Version:    ProtocolVersion,
			ChunkIndex: chunkIdx,
			PartIndex:  0,
			PartCount:  1,
			Data:       data,
		}}, nil
	}
	const headerReserve = 36
	maxDataPerPart := maxTXTBytes - headerReserve
	if maxDataPerPart < 32 {
		return nil, fmt.Errorf("max-txt-bytes %d is too small (minimum 68)", maxTXTBytes)
	}
	partCount := (len(data) + maxDataPerPart - 1) / maxDataPerPart
	if partCount > DefaultMaxPartsPerChunk {
		return nil, fmt.Errorf("chunk %d requires %d parts, exceeding maximum %d", chunkIdx, partCount, DefaultMaxPartsPerChunk)
	}
	parts := make([]ChunkPart, 0, partCount)
	for p := 0; p < partCount; p++ {
		start := p * maxDataPerPart
		end := start + maxDataPerPart
		if end > len(data) {
			end = len(data)
		}
		parts = append(parts, ChunkPart{
			Version:    ProtocolVersion,
			ChunkIndex: chunkIdx,
			PartIndex:  p,
			PartCount:  partCount,
			Data:       data[start:end],
		})
	}
	return parts, nil
}

func ReassembleChunks(manifest PostManifest, chunkRRSets [][]string, limits Limits) ([]byte, error) {
	limits = limits.withDefaults()

	if manifest.Size > limits.MaxPostSize {
		return nil, fmt.Errorf("post size %d exceeds limit %d bytes", manifest.Size, limits.MaxPostSize)
	}
	if manifest.Chunks > limits.MaxChunks {
		return nil, fmt.Errorf("chunk count %d exceeds limit %d", manifest.Chunks, limits.MaxChunks)
	}
	if manifest.CompressedSize > limits.MaxPostSize*2+1024 {
		return nil, fmt.Errorf("compressed payload size %d exceeds safety limit", manifest.CompressedSize)
	}
	if len(chunkRRSets) != manifest.Chunks {
		return nil, fmt.Errorf("expected %d chunk RRsets, got %d", manifest.Chunks, len(chunkRRSets))
	}

	var b64Builder strings.Builder
	for i := 0; i < manifest.Chunks; i++ {
		chunkData, err := reassembleSingleChunk(i, chunkRRSets[i], limits.MaxPartsPerChunk)
		if err != nil {
			return nil, fmt.Errorf("chunk c%d: %w", i, err)
		}
		b64Builder.WriteString(chunkData)
	}

	payload, err := base64.RawURLEncoding.DecodeString(b64Builder.String())
	if err != nil {
		return nil, fmt.Errorf("decode base64url payload: %w", err)
	}
	if len(payload) != manifest.CompressedSize {
		return nil, fmt.Errorf("payload size mismatch: got %d bytes, manifest expects %d", len(payload), manifest.CompressedSize)
	}

	var body []byte
	switch manifest.Encoding {
	case EncodingBase64URL:
		body = payload
	case EncodingZlibBase64URL:
		if len(payload) == 0 && manifest.Size == 0 {
			body = []byte{}
		} else {
			zr, err := zlib.NewReader(bytes.NewReader(payload))
			if err != nil {
				return nil, fmt.Errorf("open zlib stream: %w", err)
			}
			maxRead := int64(manifest.Size)
			if int64(limits.MaxPostSize) < maxRead {
				maxRead = int64(limits.MaxPostSize)
			}
			limited := io.LimitReader(zr, maxRead+1)
			decompressed, err := io.ReadAll(limited)
			closeErr := zr.Close()
			if err != nil {
				return nil, fmt.Errorf("decompress zlib stream: %w", err)
			}
			if int64(len(decompressed)) > maxRead {
				return nil, fmt.Errorf("decompressed payload exceeds declared/allowed size limit (%d bytes)", maxRead)
			}
			if closeErr != nil {
				return nil, fmt.Errorf("verify zlib checksum: %w", closeErr)
			}
			body = decompressed
		}
	default:
		return nil, fmt.Errorf("unsupported encoding %q", manifest.Encoding)
	}

	if len(body) != manifest.Size {
		return nil, fmt.Errorf("body size mismatch: got %d bytes, manifest expects %d", len(body), manifest.Size)
	}
	if !utf8.Valid(body) {
		return nil, fmt.Errorf("reconstructed body is not valid UTF-8")
	}

	sum := sha256.Sum256(body)
	actualSHA := hex.EncodeToString(sum[:])
	if actualSHA != strings.ToLower(manifest.SHA256) {
		return nil, fmt.Errorf("sha256 mismatch: computed %s, manifest expects %s", actualSHA, manifest.SHA256)
	}
	return body, nil
}

func reassembleSingleChunk(expectedChunk int, rrset []string, maxParts int) (string, error) {
	if len(rrset) == 0 {
		return "", fmt.Errorf("missing chunk records")
	}
	parts := make(map[int]string)
	expectedCount := -1

	for _, raw := range rrset {
		cp, err := ParseChunkPart(raw)
		if err != nil {
			continue
		}
		if cp.ChunkIndex != expectedChunk {
			return "", fmt.Errorf("chunk index mismatch: record says c%d, expected c%d", cp.ChunkIndex, expectedChunk)
		}
		if cp.PartCount > maxParts {
			return "", fmt.Errorf("part count %d exceeds limit %d", cp.PartCount, maxParts)
		}
		if expectedCount >= 0 && expectedCount != cp.PartCount {
			return "", fmt.Errorf("conflicting part counts (%d vs %d)", expectedCount, cp.PartCount)
		}
		expectedCount = cp.PartCount
		if existing, dup := parts[cp.PartIndex]; dup && existing != cp.Data {
			return "", fmt.Errorf("conflicting duplicate part %d/%d", cp.PartIndex, cp.PartCount)
		}
		parts[cp.PartIndex] = cp.Data
	}

	if expectedCount <= 0 {
		return "", fmt.Errorf("no valid dnsblog/1 chunk record found")
	}

	var b strings.Builder
	for p := 0; p < expectedCount; p++ {
		d, ok := parts[p]
		if !ok {
			return "", fmt.Errorf("missing part %d/%d", p, expectedCount)
		}
		b.WriteString(d)
	}
	return b.String(), nil
}
