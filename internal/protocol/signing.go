package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

type KeyPair struct {
	KeyID      string             `json:"key_id"`
	PublicKey  ed25519.PublicKey  `json:"public_key"`
	PrivateKey ed25519.PrivateKey `json:"private_key"`
}

func GenerateKeyPair(keyID string) (KeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return KeyPair{}, fmt.Errorf("generate ed25519 key: %w", err)
	}
	if keyID == "" {
		keyID = KeyFingerprint(pub)
	}
	if err := validateKeyID(keyID); err != nil {
		return KeyPair{}, err
	}
	return KeyPair{
		KeyID:      keyID,
		PublicKey:  pub,
		PrivateKey: priv,
	}, nil
}

func KeyFingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "k" + hex.EncodeToString(sum[:4])
}

func validateKeyID(kid string) error {
	if len(kid) == 0 || len(kid) > 32 {
		return fmt.Errorf("key id %q must be 1..32 characters", kid)
	}
	for i := 0; i < len(kid); i++ {
		c := kid[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return fmt.Errorf("invalid character %q in key id %q", c, kid)
		}
	}
	return nil
}

func FormatPublicKeyField(keyID string, pub ed25519.PublicKey) string {
	return keyID + ":" + base64.RawURLEncoding.EncodeToString(pub)
}

func ParsePublicKeyField(val string) (string, ed25519.PublicKey, error) {
	parts := strings.SplitN(val, ":", 2)
	if len(parts) != 2 {
		return "", nil, fmt.Errorf("expected <kid>:<base64url-pubkey>, got %q", val)
	}
	kid := parts[0]
	if err := validateKeyID(kid); err != nil {
		return "", nil, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", nil, fmt.Errorf("decode public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return "", nil, fmt.Errorf("invalid ed25519 public key length %d (expected %d)", len(raw), ed25519.PublicKeySize)
	}
	return kid, ed25519.PublicKey(raw), nil
}

func ExtractBlogKeys(meta BlogMeta) (map[string]ed25519.PublicKey, error) {
	keys := make(map[string]ed25519.PublicKey)
	if meta.PublicKey != "" {
		kid, pub, err := ParsePublicKeyField(meta.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("parse pk: %w", err)
		}
		keys[kid] = pub
	}
	if meta.PrevPublicKey != "" {
		kid, pub, err := ParsePublicKeyField(meta.PrevPublicKey)
		if err != nil {
			return nil, fmt.Errorf("parse pk_prev: %w", err)
		}
		if _, exists := keys[kid]; !exists {
			keys[kid] = pub
		}
	}
	return keys, nil
}

func CanonicalSigningPayload(domain string, m PostManifest) []byte {
	normDomain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	ct := m.ContentType
	if ct == "" {
		ct = ContentTypeMarkdown
	}
	lines := []string{
		"DNSBLOG/1-SIG",
		"domain=" + normDomain,
		"id=" + m.ID,
		"ts=" + m.Timestamp.UTC().Format(time.RFC3339),
		"title=" + EscapeValue(m.Title),
		"author=" + EscapeValue(m.Author),
		"ct=" + ct,
		fmt.Sprintf("size=%d", m.Size),
		"sha256=" + strings.ToLower(m.SHA256),
	}
	return []byte(strings.Join(lines, "\n"))
}

func SignManifest(domain string, m *PostManifest, kp KeyPair) error {
	if len(kp.PrivateKey) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid ed25519 private key length %d", len(kp.PrivateKey))
	}
	if err := validateKeyID(kp.KeyID); err != nil {
		return err
	}
	payload := CanonicalSigningPayload(domain, *m)
	sig := ed25519.Sign(kp.PrivateKey, payload)
	m.KeyID = kp.KeyID
	m.Signature = base64.RawURLEncoding.EncodeToString(sig)
	return nil
}

type SignatureState string

const (
	SigUnsigned   SignatureState = "unsigned"
	SigValid      SignatureState = "valid"
	SigInvalid    SignatureState = "invalid"
	SigUnknownKey SignatureState = "unknown_key"
)

type SignatureVerification struct {
	State  SignatureState `json:"state"`
	KeyID  string         `json:"key_id,omitempty"`
	Detail string         `json:"detail"`
}

func VerifyManifestSignature(domain string, m PostManifest, keys map[string]ed25519.PublicKey) SignatureVerification {
	if m.Signature == "" && m.KeyID == "" {
		return SignatureVerification{
			State:  SigUnsigned,
			Detail: "post is not signed (SHA-256 verifies content integrity only, not publisher authenticity)",
		}
	}
	if m.Signature == "" || m.KeyID == "" {
		return SignatureVerification{
			State:  SigInvalid,
			KeyID:  m.KeyID,
			Detail: "manifest has incomplete signature fields (both kid and sig are required)",
		}
	}
	pub, ok := keys[m.KeyID]
	if !ok {
		return SignatureVerification{
			State:  SigUnknownKey,
			KeyID:  m.KeyID,
			Detail: fmt.Sprintf("signing key %q is not published in _blog.%s", m.KeyID, domain),
		}
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(m.Signature)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return SignatureVerification{
			State:  SigInvalid,
			KeyID:  m.KeyID,
			Detail: "malformed Ed25519 signature encoding",
		}
	}
	payload := CanonicalSigningPayload(domain, m)
	if !ed25519.Verify(pub, payload, sigBytes) {
		return SignatureVerification{
			State:  SigInvalid,
			KeyID:  m.KeyID,
			Detail: fmt.Sprintf("Ed25519 signature verification failed for key %q", m.KeyID),
		}
	}
	return SignatureVerification{
		State:  SigValid,
		KeyID:  m.KeyID,
		Detail: fmt.Sprintf("verified Ed25519 signature with key %q", m.KeyID),
	}
}
