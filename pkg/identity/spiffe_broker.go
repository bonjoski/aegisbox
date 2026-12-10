package identity

import (
	"crypto/mldsa"
	"encoding/base64"
	"fmt"
	"sync"
	"time"
)

const mldsa87SigSize = 4627

// SVID represents a signed workload SPIFFE Verifiable Identity Document.
type SVID struct {
	SPIFFEID  string    `json:"spiffe_id"`
	VMID      string    `json:"vm_id"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Signature string    `json:"signature"`
}

// SPIFFEBroker mints and validates local workload identities using ML-DSA-87.
type SPIFFEBroker struct {
	trustDomain string
	pubKey      *mldsa.PublicKey
	privKey     *mldsa.PrivateKey
	mu          sync.RWMutex
}

// NewSPIFFEBroker initializes a local SPIFFE broker for the given trust domain.
func NewSPIFFEBroker(trustDomain string) (*SPIFFEBroker, error) {
	if trustDomain == "" {
		trustDomain = "aegisbox.local"
	}

	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, fmt.Errorf("failed to generate ML-DSA-87 SPIFFE signing key: %w", err)
	}

	return &SPIFFEBroker{
		trustDomain: trustDomain,
		pubKey:      priv.PublicKey(),
		privKey:     priv,
	}, nil
}

// IssueWorkloadSVID mints an SVID for a microVM workload.
func (b *SPIFFEBroker) IssueWorkloadSVID(vmID, workloadID string, ttl time.Duration) (*SVID, error) {
	if vmID == "" || workloadID == "" {
		return nil, fmt.Errorf("vmID and workloadID must not be empty")
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}

	spiffeID := fmt.Sprintf("spiffe://%s/vm/%s/workload/%s", b.trustDomain, vmID, workloadID)
	now := time.Now().UTC()
	expiresAt := now.Add(ttl)

	payload := fmt.Sprintf("%s|%s|%d|%d", spiffeID, vmID, now.Unix(), expiresAt.Unix())
	b.mu.RLock()
	priv := b.privKey
	b.mu.RUnlock()
	if priv == nil {
		return nil, fmt.Errorf("broker missing ML-DSA-87 private key")
	}
	sig, err := priv.Sign(nil, []byte(payload), nil)
	if err != nil {
		return nil, fmt.Errorf("failed to sign SVID with ML-DSA-87: %w", err)
	}

	return &SVID{
		SPIFFEID:  spiffeID,
		VMID:      vmID,
		IssuedAt:  now,
		ExpiresAt: expiresAt,
		Signature: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// ValidateSVID verifies an SVID's ML-DSA-87 signature and expiration.
func (b *SPIFFEBroker) ValidateSVID(svid *SVID) (bool, error) {
	if svid == nil {
		return false, fmt.Errorf("svid cannot be nil")
	}

	if time.Now().UTC().After(svid.ExpiresAt) {
		return false, fmt.Errorf("svid expired at %s", svid.ExpiresAt)
	}

	if len(svid.Signature) != base64.StdEncoding.EncodedLen(mldsa87SigSize) {
		return false, nil
	}
	sigBytes, err := base64.StdEncoding.DecodeString(svid.Signature)
	if err != nil {
		return false, fmt.Errorf("invalid base64 signature: %w", err)
	}
	if len(sigBytes) != mldsa87SigSize {
		return false, nil
	}

	payload := fmt.Sprintf("%s|%s|%d|%d", svid.SPIFFEID, svid.VMID, svid.IssuedAt.Unix(), svid.ExpiresAt.Unix())
	b.mu.RLock()
	pub := b.pubKey
	b.mu.RUnlock()
	if pub == nil {
		return false, fmt.Errorf("broker missing ML-DSA-87 public key")
	}
	if pub.Parameters() != mldsa.MLDSA87() {
		return false, fmt.Errorf("unsupported ML-DSA parameter set %v (CNSA 2.0 requires ML-DSA-87)", pub.Parameters())
	}
	valid := mldsa.Verify(pub, []byte(payload), sigBytes, nil) == nil

	return valid, nil
}
