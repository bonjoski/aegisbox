package audit

import (
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

// GenesisHash is the root 128-hex SHA-512 seed hash for audit chain initiation.
const (
	GenesisHash        = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	mldsa87PubKeySize  = 2592
	mldsa87SigSize     = 4627
)

// AuditSigner manages an append-only, tamper-evident CNSA 2.0 cryptographic audit chain.
type AuditSigner struct {
	sessionID string
	pubKey    *mldsa.PublicKey
	privKey   *mldsa.PrivateKey
	prevHash  string
	sequence  uint64
	records   []AuditRecord
	startedAt time.Time
	mu        sync.Mutex
}

// NewAuditSigner initializes a signer with a fresh ML-DSA-87 keypair for the session.
func NewAuditSigner(sessionID string) (*AuditSigner, error) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, fmt.Errorf("failed to generate ML-DSA-87 audit signing keypair: %w", err)
	}

	return &AuditSigner{
		sessionID: sessionID,
		pubKey:    priv.PublicKey(),
		privKey:   priv,
		prevHash:  GenesisHash,
		sequence:  0,
		records:   make([]AuditRecord, 0),
		startedAt: time.Now().UTC(),
	}, nil
}

// AppendEvent records a new event into the hash chain, computing SHA-512 and ML-DSA-87 signature.
func (s *AuditSigner) AppendEvent(eventType AuditEventType, vmID, payloadJSON string) (*AuditRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	nextSeq := s.sequence + 1
	nowUTC := time.Now().UTC().Format(time.RFC3339Nano)

	// Compute canonical digest: seq | timestamp | prevHash | eventType | vmID | payload
	dataToHash := fmt.Sprintf("%d|%s|%s|%s|%s|%s",
		nextSeq, nowUTC, s.prevHash, eventType, vmID, payloadJSON)

	h := sha512.Sum512([]byte(dataToHash))
	recordHash := hex.EncodeToString(h[:])

	// Sign the computed record hash with ML-DSA-87
	sig, err := s.privKey.Sign(nil, []byte(recordHash), nil)
	if err != nil {
		return nil, fmt.Errorf("failed to sign audit record with ML-DSA-87: %w", err)
	}
	sigBase64 := base64.StdEncoding.EncodeToString(sig)

	s.sequence = nextSeq
	record := AuditRecord{
		SequenceNum:          nextSeq,
		TimestampUTC:         nowUTC,
		PrevRecordHashSHA512: s.prevHash,
		EventType:            eventType,
		VMID:                 vmID,
		PayloadJSON:          payloadJSON,
		RecordHashSHA512:     recordHash,
		Signature:            sigBase64,
	}

	s.records = append(s.records, record)
	s.prevHash = recordHash

	return &record, nil
}

// ExportBundle seals and exports the complete session audit bundle.
func (s *AuditSigner) ExportBundle() *SessionAuditBundle {
	s.mu.Lock()
	defer s.mu.Unlock()

	recordsCopy := make([]AuditRecord, len(s.records))
	copy(recordsCopy, s.records)

	return &SessionAuditBundle{
		SessionID:         s.sessionID,
		StartedAt:         s.startedAt,
		EndedAt:           time.Now().UTC(),
		PublicKeyBase64:   base64.StdEncoding.EncodeToString(s.pubKey.Bytes()),
		GenesisHashSHA512: GenesisHash,
		FinalHashSHA512:   s.prevHash,
		Records:           recordsCopy,
	}
}

// VerifyAuditBundle validates the cryptographic integrity of an exported session audit bundle.
// Returns (true, 0, nil) if valid, or (false, tamperedSeq, error) on tampering.
func VerifyAuditBundle(bundle *SessionAuditBundle) (bool, uint64, error) {
	if bundle == nil {
		return false, 0, fmt.Errorf("nil audit bundle")
	}

	if len(bundle.PublicKeyBase64) != base64.StdEncoding.EncodedLen(mldsa87PubKeySize) {
		return false, 0, fmt.Errorf("invalid ML-DSA-87 public key base64 length: %d", len(bundle.PublicKeyBase64))
	}
	pubKeyBytes, err := base64.StdEncoding.DecodeString(bundle.PublicKeyBase64)
	if err != nil {
		return false, 0, fmt.Errorf("invalid public key base64: %w", err)
	}

	if len(pubKeyBytes) != mldsa87PubKeySize {
		return false, 0, fmt.Errorf("invalid ML-DSA-87 public key size: %d", len(pubKeyBytes))
	}
	pubKey, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pubKeyBytes)
	if err != nil {
		return false, 0, fmt.Errorf("invalid ML-DSA-87 public key: %w", err)
	}

	if bundle.GenesisHashSHA512 != GenesisHash {
		return false, 0, fmt.Errorf("genesis hash mismatch: bundle declared %s, expected %s",
			bundle.GenesisHashSHA512, GenesisHash)
	}
	expectedPrevHash := GenesisHash

	for i, record := range bundle.Records {
		expectedSeq := uint64(i + 1)
		if record.SequenceNum != expectedSeq {
			return false, record.SequenceNum, fmt.Errorf("sequence mismatch: expected %d, got %d", expectedSeq, record.SequenceNum)
		}

		if record.PrevRecordHashSHA512 != expectedPrevHash {
			return false, record.SequenceNum, fmt.Errorf("hash chain broken at sequence %d: expected prev hash %s, got %s",
				record.SequenceNum, expectedPrevHash, record.PrevRecordHashSHA512)
		}

		// Recompute hash
		dataToHash := fmt.Sprintf("%d|%s|%s|%s|%s|%s",
			record.SequenceNum, record.TimestampUTC, record.PrevRecordHashSHA512,
			record.EventType, record.VMID, record.PayloadJSON)

		h := sha512.Sum512([]byte(dataToHash))
		computedHash := hex.EncodeToString(h[:])

		if computedHash != record.RecordHashSHA512 {
			return false, record.SequenceNum, fmt.Errorf("tampered payload or hash at sequence %d: declared %s, computed %s",
				record.SequenceNum, record.RecordHashSHA512, computedHash)
		}

		// Verify ML-DSA-87 signature with fail-closed length bound before base64 decode
		if len(record.Signature) != base64.StdEncoding.EncodedLen(mldsa87SigSize) {
			return false, record.SequenceNum, fmt.Errorf("invalid ML-DSA-87 signature base64 length at sequence %d: %d", record.SequenceNum, len(record.Signature))
		}
		sigBytes, err := base64.StdEncoding.DecodeString(record.Signature)
		if err != nil {
			return false, record.SequenceNum, fmt.Errorf("invalid signature base64 at sequence %d: %w", record.SequenceNum, err)
		}
		if len(sigBytes) != mldsa87SigSize {
			return false, record.SequenceNum, fmt.Errorf("invalid ML-DSA-87 signature size at sequence %d: %d", record.SequenceNum, len(sigBytes))
		}

		if err := mldsa.Verify(pubKey, []byte(record.RecordHashSHA512), sigBytes, nil); err != nil {
			return false, record.SequenceNum, fmt.Errorf("cryptographic signature verification failed at sequence %d", record.SequenceNum)
		}

		expectedPrevHash = record.RecordHashSHA512
	}

	if expectedPrevHash != bundle.FinalHashSHA512 {
		return false, uint64(len(bundle.Records)), fmt.Errorf("final hash mismatch: bundle declared %s, evaluated %s",
			bundle.FinalHashSHA512, expectedPrevHash)
	}

	return true, 0, nil
}
