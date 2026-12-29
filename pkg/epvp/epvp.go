// Package epvp implements PPMS v1 policy manifest emission, schema-driven
// fail-closed EPVP v1 policy validation, and BONJOSKI_POLICY_AEGISBOX
// startup enforcement for Aegisbox via github.com/bonjoski/kit/epvp.
package epvp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	kitepvp "github.com/bonjoski/kit/epvp"
)

const (
	// ProtocolVersion is the supported EPVP wire protocol version.
	ProtocolVersion = kitepvp.ProtocolVersion
	// ToolName is the canonical Aegisbox tool identifier.
	ToolName = "aegisbox"
	// PolicyEnvVar is the ambient environment variable carrying the effective policy JSON.
	PolicyEnvVar = "BONJOSKI_POLICY_AEGISBOX"
	// MaxEnvPolicyBytes caps BONJOSKI_POLICY_AEGISBOX at 64 KiB.
	MaxEnvPolicyBytes = kitepvp.MaxEnvPolicyBytes
	// MaxRequestBytes caps incoming EPVP stdin envelopes at 64 KiB.
	MaxRequestBytes = kitepvp.MaxRequestBytes
	// MaxArrayItems caps per-field list lengths to prevent resource exhaustion.
	MaxArrayItems = kitepvp.MaxArrayItems
	// MaxStringLen caps individual string values to prevent resource exhaustion.
	MaxStringLen = kitepvp.MaxStringLen
)

// ErrPolicyInvalid is returned when BONJOSKI_POLICY_AEGISBOX fails fail-closed validation.
var ErrPolicyInvalid = errors.New("epvp: invalid BONJOSKI_POLICY_AEGISBOX policy")

// PolicyError wraps a redacted fail-closed validation or enforcement failure.
type PolicyError struct {
	Field   string
	Code    string
	Message string
}

func (e *PolicyError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("%s: field %s (%s): %s", ErrPolicyInvalid.Error(), e.Field, e.Code, e.Message)
}

func (e *PolicyError) Unwrap() error {
	return ErrPolicyInvalid
}

//go:embed policy.manifest.json
var embeddedManifest []byte

// Request is the EPVP v1 validation request envelope.
type Request = kitepvp.Request

// ValidationError describes a single fail-closed policy violation without echoing raw policy values.
type ValidationError = kitepvp.ValidationError

// Response is the EPVP v1 validation response envelope.
type Response = kitepvp.Response

// Policy represents the effective runtime policy for Aegisbox.
type Policy struct {
	MaxMemoryMB       int      `json:"max_memory_mb"`
	MaxVCPUs          int      `json:"max_vcpus"`
	TimeoutSeconds    int      `json:"timeout_seconds"`
	EphemeralCOW      bool     `json:"ephemeral_cow"`
	NetworkIsolation  string   `json:"network_isolation"`
	PinnedDNSDomains  []string `json:"pinned_dns_domains"`
	PrewarmPoolSize   int      `json:"prewarm_pool_size"`
	VsockCIDBase      int      `json:"vsock_cid_base"`
	AllowHostApproval bool     `json:"allow_host_approval"`
}

// DefaultPolicy returns Aegisbox's fail-closed PPMS v1 baseline policy.
func DefaultPolicy() Policy {
	return Policy{
		MaxMemoryMB:       2048,
		MaxVCPUs:          2,
		TimeoutSeconds:    300,
		EphemeralCOW:      true,
		NetworkIsolation:  "airgapped",
		PinnedDNSDomains:  []string{"github.com", "api.github.com", "registry.npmjs.org", "pypi.org"},
		PrewarmPoolSize:   2,
		VsockCIDBase:      2,
		AllowHostApproval: true,
	}
}

// ExecCheckRequest captures runtime execution parameters validated against Policy.
type ExecCheckRequest struct {
	MemoryMB              int
	VCPUs                 int
	TimeoutSeconds        int
	Engine                string
	AllowDegradedLocal    bool
	ForceUnvetted         bool
	Profile               string
	Airgap                bool
	ProfileAllowedDomains []string
	HasCustomRoutes       bool
	ProxyTargetHosts      []string
}

// CheckExec verifies that requested execution options comply with Policy fail-closed.
func (p Policy) CheckExec(req ExecCheckRequest) error {
	if req.MemoryMB > 0 && p.MaxMemoryMB > 0 && req.MemoryMB > p.MaxMemoryMB {
		return &PolicyError{
			Field:   "max_memory_mb",
			Code:    "POLICY_BLOCK",
			Message: fmt.Sprintf("requested memory %d MiB exceeds policy max_memory_mb=%d", req.MemoryMB, p.MaxMemoryMB),
		}
	}
	if req.VCPUs > 0 && p.MaxVCPUs > 0 && req.VCPUs > p.MaxVCPUs {
		return &PolicyError{
			Field:   "max_vcpus",
			Code:    "POLICY_BLOCK",
			Message: fmt.Sprintf("requested vCPUs %d exceeds policy max_vcpus=%d", req.VCPUs, p.MaxVCPUs),
		}
	}
	if req.TimeoutSeconds > 0 && p.TimeoutSeconds > 0 && req.TimeoutSeconds > p.TimeoutSeconds {
		return &PolicyError{
			Field:   "timeout_seconds",
			Code:    "POLICY_BLOCK",
			Message: fmt.Sprintf("requested timeout %ds exceeds policy timeout_seconds=%d", req.TimeoutSeconds, p.TimeoutSeconds),
		}
	}
	if p.EphemeralCOW {
		if req.Engine == "local" || req.AllowDegradedLocal {
			return &PolicyError{
				Field:   "ephemeral_cow",
				Code:    "POLICY_BLOCK",
				Message: "ephemeral_cow=true forbids degraded local execution without CoW isolation",
			}
		}
		if req.ForceUnvetted {
			return &PolicyError{
				Field:   "ephemeral_cow",
				Code:    "POLICY_BLOCK",
				Message: "ephemeral_cow=true forbids --force-unvetted host promotion",
			}
		}
	}
	switch p.NetworkIsolation {
	case "airgapped":
		if strings.EqualFold(req.Profile, "permissive") || req.HasCustomRoutes || len(req.ProxyTargetHosts) > 0 || (!req.Airgap && len(req.ProfileAllowedDomains) > 0) {
			return &PolicyError{
				Field:   "network_isolation",
				Code:    "POLICY_BLOCK",
				Message: "network_isolation=airgapped forbids permissive profiles, proxy routes/relays, or outbound domains",
			}
		}
	case "pinned":
		if strings.EqualFold(req.Profile, "permissive") {
			return &PolicyError{
				Field:   "network_isolation",
				Code:    "POLICY_BLOCK",
				Message: "network_isolation=pinned forbids permissive profile",
			}
		}
		allowed := make(map[string]struct{}, len(p.PinnedDNSDomains))
		for _, d := range p.PinnedDNSDomains {
			allowed[strings.ToLower(strings.TrimSpace(d))] = struct{}{}
		}
		for _, d := range req.ProfileAllowedDomains {
			if _, ok := allowed[strings.ToLower(strings.TrimSpace(d))]; !ok {
				return &PolicyError{
					Field:   "pinned_dns_domains",
					Code:    "POLICY_BLOCK",
					Message: "requested egress domain is not permitted by pinned_dns_domains",
				}
			}
		}
		if req.HasCustomRoutes && len(req.ProxyTargetHosts) == 0 {
			return &PolicyError{
				Field:   "pinned_dns_domains",
				Code:    "POLICY_BLOCK",
				Message: "custom proxy routes require a valid hostname in pinned_dns_domains",
			}
		}
		for _, host := range req.ProxyTargetHosts {
			h := strings.ToLower(strings.TrimSpace(host))
			if h == "" {
				return &PolicyError{
					Field:   "pinned_dns_domains",
					Code:    "POLICY_BLOCK",
					Message: "credential proxy relay without an explicit target host is forbidden under network_isolation=pinned",
				}
			}
			if _, ok := allowed[h]; !ok {
				return &PolicyError{
					Field:   "pinned_dns_domains",
					Code:    "POLICY_BLOCK",
					Message: "credential proxy target host is not permitted by pinned_dns_domains",
				}
			}
		}
	}
	return nil
}

var (
	validatorOnce sync.Once
	validatorInst *kitepvp.Validator
)

func validator() *kitepvp.Validator {
	validatorOnce.Do(func() {
		v, err := kitepvp.NewValidator(ToolName, embeddedManifest)
		if err != nil {
			panic("epvp: corrupt embedded policy.manifest.json: " + err.Error())
		}
		validatorInst = v
	})
	return validatorInst
}

// ManifestBytes returns a copy of the embedded canonical PPMS v1 manifest.
func ManifestBytes() []byte {
	return validator().ManifestBytes()
}

// LoadFromEnv reads and strictly validates BONJOSKI_POLICY_AEGISBOX if set.
// When unset, it returns (DefaultPolicy(), false, nil) to preserve zero-config UX.
// When set, malformed, oversized (>64 KiB), or schema-invalid payloads fail closed.
func LoadFromEnv() (Policy, bool, error) {
	raw, ok := os.LookupEnv(PolicyEnvVar)
	return LoadFromEnvValue(raw, ok)
}

// LoadFromEnvValue validates a candidate policy environment value.
func LoadFromEnvValue(raw string, isSet bool) (Policy, bool, error) {
	if !isSet {
		return DefaultPolicy(), false, nil
	}
	pol := DefaultPolicy()
	if _, err := validator().LoadEnvValueInto(raw, true, &pol); err != nil {
		var pe *kitepvp.PolicyError
		if errors.As(err, &pe) {
			field := pe.Field
			if pe.Code == "UNKNOWN_FIELD" {
				field = "$"
			}
			return Policy{}, true, &PolicyError{Field: field, Code: pe.Code, Message: pe.Message}
		}
		return Policy{}, true, &PolicyError{Field: "$", Code: "MALFORMED_JSON", Message: "failed to decode policy object"}
	}
	if errs := validateAegisboxDomains(pol.PinnedDNSDomains); len(errs) > 0 {
		return Policy{}, true, &PolicyError{Field: errs[0].Field, Code: errs[0].Code, Message: errs[0].Message}
	}
	return pol, true, nil
}

// DecodePolicyBlock validates and decodes a raw Aegisbox policy JSON block.
func DecodePolicyBlock(raw []byte) (Policy, error) {
	pol, _, err := LoadFromEnvValue(string(raw), true)
	return pol, err
}

// ValidateReader reads an EPVP v1 JSON request from r and validates the Aegisbox policy block.
func ValidateReader(r io.Reader) Response {
	resp := Response{ProtocolVersion: ProtocolVersion, Tool: ToolName}
	if r == nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "validation input stream is nil"}}
		return resp
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "READ_ERROR", Message: "failed to read validation request"}}
		return resp
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "empty validation payload"}}
		return resp
	}
	if len(raw) > MaxRequestBytes {
		resp.Errors = []ValidationError{{Field: "$", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("validation payload exceeds %d byte cap", MaxRequestBytes)}}
		return resp
	}
	return ValidateBytes(raw)
}

// ValidateBytes validates a raw JSON EPVP v1 request payload.
func ValidateBytes(raw []byte) Response {
	resp := validator().ValidateBytes(raw)
	redactUnknownFieldErrors(resp.Errors)
	if len(resp.Errors) > 0 {
		return resp
	}
	var req Request
	if err := json.Unmarshal(raw, &req); err != nil {
		resp.Errors = append(resp.Errors, ValidationError{Field: "$", Code: "MALFORMED_JSON", Message: "failed to decode validated EPVP request"})
		resp.Valid = false
		return resp
	}
	pol, decErr := decodeValidatedPolicy(req.Policy)
	if decErr != nil {
		resp.Errors = append(resp.Errors, *decErr)
		resp.Valid = false
		return resp
	}
	resp.Errors = append(resp.Errors, validateAegisboxDomains(pol.PinnedDNSDomains)...)
	resp.Warnings = append(resp.Warnings, checkAegisboxWarnings(pol)...)
	resp.Valid = len(resp.Errors) == 0
	return resp
}

// ValidatePolicyBlock strictly validates a raw policy JSON object against the embedded PPMS v1 schema.
func ValidatePolicyBlock(rawPolicy []byte) []ValidationError {
	errs, _ := validator().ValidatePolicyBlock(rawPolicy)
	redactUnknownFieldErrors(errs)
	if len(errs) > 0 {
		return errs
	}
	pol, decErr := decodeValidatedPolicy(rawPolicy)
	if decErr != nil {
		return []ValidationError{*decErr}
	}
	return validateAegisboxDomains(pol.PinnedDNSDomains)
}

func decodeValidatedPolicy(rawPolicy []byte) (Policy, *ValidationError) {
	pol := DefaultPolicy()
	if err := json.Unmarshal(rawPolicy, &pol); err != nil {
		return Policy{}, &ValidationError{Field: "policy", Code: "MALFORMED_JSON", Message: "failed to decode validated policy object"}
	}
	return pol, nil
}

func redactUnknownFieldErrors(errs []ValidationError) {
	for i := range errs {
		if errs[i].Code == "UNKNOWN_FIELD" {
			errs[i].Field = "$"
		}
	}
}

func validateAegisboxDomains(domains []string) []ValidationError {
	var errs []ValidationError
	for i, d := range domains {
		if len(d) > 253 {
			errs = append(errs, ValidationError{
				Field:   fmt.Sprintf("pinned_dns_domains[%d]", i),
				Code:    "INVALID_VALUE",
				Message: "hostname exceeds RFC 1035 maximum length of 253 characters",
			})
		}
	}
	return errs
}

func checkAegisboxWarnings(pol Policy) []string {
	var warnings []string
	if !pol.EphemeralCOW {
		warnings = append(warnings, "ephemeral_cow=false weakens copy-on-write isolation")
	}
	if pol.NetworkIsolation == "bridge" {
		warnings = append(warnings, "network_isolation=bridge permits outbound network egress beyond pinned DNS allowlist")
	}
	return warnings
}
