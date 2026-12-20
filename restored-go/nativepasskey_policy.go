package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strconv"
	"strings"

	authprotocol "github.com/gdy666/lucky/authprotocol"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// ---------------------------------------------------------------------------
// Native Passkey policy (reimplementation of gdylib/passkey/policy)
// ---------------------------------------------------------------------------

func npNormalizeDomainName(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("invalid domain label")
	}
	ascii, err := idna.Lookup.ToASCII(s)
	if err != nil {
		return "", err
	}
	ascii = strings.ToLower(ascii)
	ascii = strings.TrimSuffix(ascii, ".")
	if len(ascii) > 253 {
		return "", errors.New("domain name is too long")
	}
	if ascii == "" {
		return "", errors.New("invalid domain label")
	}
	for _, label := range strings.Split(ascii, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", errors.New("invalid domain label")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid domain label")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", errors.New("invalid domain label")
			}
		}
	}
	return ascii, nil
}

func npNormalizeRPID(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimSuffix(s, ".")
	s = strings.ToLower(s)
	if s == "" {
		return "", errors.New("passkey: RP ID must be a domain name")
	}
	norm, err := npNormalizeDomainName(s)
	if err != nil {
		return "", fmt.Errorf("passkey: RP ID must be a domain name")
	}
	norm = strings.TrimSuffix(norm, ".")
	if net.ParseIP(norm) != nil {
		return "", errors.New("passkey: RP ID must be a domain name")
	}
	if norm != "localhost" {
		if ps, _ := publicsuffix.PublicSuffix(norm); ps == norm {
			return "", errors.New("passkey: RP ID must not be a public suffix")
		}
	}
	return norm, nil
}

func npIsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// npCanonicalOrigin validates and canonicalizes a scheme://host[:port] origin.
func npCanonicalOrigin(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Opaque != "" {
		return "", fmt.Errorf("passkey: invalid origin %q", trimmed)
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(trimmed, "#") || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("passkey: origin %q must only contain scheme and host", trimmed)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", fmt.Errorf("passkey: origin %q must use HTTPS", trimmed)
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("passkey: invalid origin %q", trimmed)
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("passkey: origin %q has an invalid port", trimmed)
		}
	}
	ip := net.ParseIP(host)
	var canonHost string
	if ip != nil {
		canonHost = ip.String()
	} else {
		nh, err := npNormalizeDomainName(host)
		if err != nil {
			return "", fmt.Errorf("passkey: invalid origin host %q", host)
		}
		canonHost = nh
	}
	if scheme == "http" && !npIsLoopbackHost(canonHost) {
		return "", fmt.Errorf("passkey: origin %q must use HTTPS", trimmed)
	}
	// Default ports are stripped.
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	hostPort := canonHost
	if strings.Contains(canonHost, ":") {
		hostPort = "[" + canonHost + "]"
	}
	if port != "" {
		hostPort += ":" + port
	}
	return scheme + "://" + hostPort, nil
}

func npOriginHostname(canonicalOrigin string) string {
	u, err := url.Parse(canonicalOrigin)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func npHostMatchesRPID(host, rpID string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	r := strings.ToLower(strings.TrimSuffix(rpID, "."))
	if h == "" || r == "" {
		return false
	}
	return h == r || strings.HasSuffix(h, "."+r)
}

// npPolicyConfigNormalized mirrors policy.Config.Normalized.
func npPolicyConfigNormalized(displayName, rpID string, origins []string) (string, string, []string, error) {
	displayName = strings.TrimSpace(displayName)
	if displayName == "" {
		return "", "", nil, errors.New("passkey: relying-party display name is required")
	}
	normRPID, err := npNormalizeRPID(rpID)
	if err != nil {
		return "", "", nil, err
	}
	if len(origins) == 0 {
		return "", "", nil, errors.New("passkey: at least one allowed origin is required")
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(origins))
	for _, raw := range origins {
		canon, err := npCanonicalOrigin(raw)
		if err != nil {
			return "", "", nil, err
		}
		host := npOriginHostname(canon)
		if !npHostMatchesRPID(host, normRPID) {
			return "", "", nil, fmt.Errorf("passkey: origin host %q is outside RP ID %q", host, normRPID)
		}
		if seen[canon] {
			continue
		}
		seen[canon] = true
		out = append(out, canon)
	}
	return displayName, normRPID, out, nil
}

// ---------------------------------------------------------------------------
// Native Passkey origin rules
// ---------------------------------------------------------------------------

type npOriginRule struct {
	Canonical string // canonical display string (wildcards kept)
	Scheme    string
	Host      string // exact host or wildcard suffix without "*."
	Port      string
	Wildcard  bool
}

const npWildcardSentinel = "lucky-passkey-wildcard."

func npParseOriginRule(raw string) (npOriginRule, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.Contains(trimmed, "*") {
		u, err := url.Parse(trimmed)
		if err != nil || u.Host == "" {
			return npOriginRule{}, fmt.Errorf("native Passkey: invalid origin rule %q", trimmed)
		}
		host := u.Hostname()
		if !strings.HasPrefix(host, "*.") {
			return npOriginRule{}, errors.New("native Passkey: origin wildcard must be the leading host label")
		}
		suffix := strings.TrimPrefix(host, "*.")
		if suffix == "" {
			return npOriginRule{}, errors.New("native Passkey: invalid origin wildcard host")
		}
		rewritten := *u
		sentinelHost := npWildcardSentinel + suffix
		if p := u.Port(); p != "" {
			sentinelHost += ":" + p
		}
		rewritten.Host = sentinelHost
		canon, err := npCanonicalOrigin(rewritten.String())
		if err != nil {
			return npOriginRule{}, err
		}
		cu, err := url.Parse(canon)
		if err != nil {
			return npOriginRule{}, fmt.Errorf("native Passkey: invalid origin rule %q", trimmed)
		}
		hostname := strings.ToLower(cu.Hostname())
		if !strings.HasPrefix(hostname, npWildcardSentinel) {
			return npOriginRule{}, errors.New("native Passkey: invalid origin wildcard host")
		}
		base := strings.TrimPrefix(hostname, npWildcardSentinel)
		if base == "" || strings.Contains(base, npWildcardSentinel) {
			return npOriginRule{}, errors.New("native Passkey: invalid origin wildcard host")
		}
		displayHost := "*." + base
		if port := cu.Port(); port != "" {
			displayHost += ":" + port
		}
		return npOriginRule{
			Canonical: cu.Scheme + "://" + displayHost,
			Scheme:    cu.Scheme,
			Host:      base,
			Port:      cu.Port(),
			Wildcard:  true,
		}, nil
	}
	canon, err := npCanonicalOrigin(trimmed)
	if err != nil {
		return npOriginRule{}, err
	}
	return npOriginRuleFromCanonical(canon)
}

func npOriginRuleFromCanonical(canon string) (npOriginRule, error) {
	u, err := url.Parse(canon)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return npOriginRule{}, fmt.Errorf("native Passkey: invalid origin rule %q", canon)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return npOriginRule{}, fmt.Errorf("native Passkey: invalid origin rule %q", canon)
	}
	return npOriginRule{Canonical: canon, Scheme: u.Scheme, Host: host, Port: u.Port()}, nil
}

func (r npOriginRule) Matches(canonicalOrigin string) (bool, error) {
	u, err := url.Parse(canonicalOrigin)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false, fmt.Errorf("native Passkey: invalid origin %q", canonicalOrigin)
	}
	if !strings.EqualFold(u.Scheme, r.Scheme) {
		return false, nil
	}
	if u.Port() != r.Port {
		return false, nil
	}
	host := strings.ToLower(u.Hostname())
	if r.Wildcard {
		if host == r.Host {
			return false, nil
		}
		return strings.HasSuffix(host, "."+r.Host), nil
	}
	return host == r.Host, nil
}

func npOriginRulesOverlap(a, b npOriginRule) bool {
	if a.Scheme != b.Scheme || a.Port != b.Port {
		return false
	}
	switch {
	case a.Wildcard && b.Wildcard:
		return a.Host == b.Host || strings.HasSuffix(a.Host, "."+b.Host) || strings.HasSuffix(b.Host, "."+a.Host)
	case a.Wildcard:
		return strings.HasSuffix(b.Host, "."+a.Host) && b.Host != a.Host
	case b.Wildcard:
		return strings.HasSuffix(a.Host, "."+b.Host) && a.Host != b.Host
	default:
		return a.Host == b.Host
	}
}

// ---------------------------------------------------------------------------
// Native Passkey config normalization
// ---------------------------------------------------------------------------

const (
	npMaxProfiles       = 64
	npMaxOrigins        = 64
	npMaxProfileName    = 253
	npMaxDisplayName    = 256
	npMaxRPID           = 253
	npMaxOriginBytes    = 2048
	npMaxUsername       = 128
	npMaxEmailBytes     = 320
	npMaxAvatarBytes    = 262144
	npMaxRemark         = 2048
	npMaxTwoFAKeyBytes  = 512
	npMaxCredentialName = 128
	npMaxLocalUsers     = 4096
	npMaxCredentials    = 64
	npMaxStorageBytes   = 32 << 20
)

func npNormalizeConfig(cfg *authprotocol.NativePasskeyConfig) (*authprotocol.NativePasskeyConfig, error) {
	if cfg == nil {
		return nil, errors.New("native Passkey configuration is required")
	}
	out := *cfg
	if out.Version != 1 {
		return nil, fmt.Errorf("unsupported native Passkey configuration version %d", out.Version)
	}
	if out.EnrollmentTTLSeconds < 60 || out.EnrollmentTTLSeconds > 86400 {
		return nil, errors.New("enrollment link lifetime must be between 60 seconds and 24 hours")
	}
	out.BridgeProfileKey = strings.TrimSpace(out.BridgeProfileKey)
	out.WebRuleKey = strings.TrimSpace(out.WebRuleKey)
	out.WebSubRuleKey = strings.TrimSpace(out.WebSubRuleKey)
	if len(out.RPProfiles) > npMaxProfiles {
		return nil, fmt.Errorf("native Passkey supports at most %d RP profiles", npMaxProfiles)
	}
	profiles := make([]authprotocol.NativePasskeyProfile, len(out.RPProfiles))
	seenKeys := map[string]bool{}
	// Existing rules from previous profiles (for duplicate/overlap checks).
	type ownedRule struct {
		profileName string
		rule        npOriginRule
	}
	var allRules []ownedRule
	for i, p := range out.RPProfiles {
		p.Key = strings.TrimSpace(p.Key)
		p.Name = strings.TrimSpace(p.Name)
		p.DisplayName = strings.TrimSpace(p.DisplayName)
		p.RPID = strings.TrimSpace(p.RPID)
		p.PublicOrigin = strings.TrimSpace(p.PublicOrigin)
		if p.Key == "" || p.Name == "" {
			return nil, fmt.Errorf("RP profile %d requires a key and name", i+1)
		}
		if len(p.Key) > 128 || len(p.Name) > npMaxProfileName || len(p.DisplayName) > npMaxDisplayName || len(p.RPID) > npMaxRPID {
			return nil, fmt.Errorf("RP profile %q contains an overlong field", p.Name)
		}
		if len(p.Origins) > npMaxOrigins {
			return nil, fmt.Errorf("RP profile %q supports at most %d origins", p.Name, npMaxOrigins)
		}
		if len(p.PublicOrigin) > npMaxOriginBytes {
			return nil, fmt.Errorf("RP profile %q contains an overlong origin", p.Name)
		}
		origins := make([]string, len(p.Origins))
		for j, o := range p.Origins {
			o = strings.TrimSpace(o)
			if len(o) > npMaxOriginBytes {
				return nil, fmt.Errorf("RP profile %q contains an overlong origin", p.Name)
			}
			origins[j] = o
		}
		p.Origins = origins
		if seenKeys[p.Key] {
			return nil, fmt.Errorf("RP profile key %q is duplicated", p.Key)
		}
		seenKeys[p.Key] = true
		// Canonicalize public origin.
		publicCanon, err := npCanonicalOrigin(p.PublicOrigin)
		if err != nil {
			return nil, fmt.Errorf("RP profile %q public origin: %w", p.Name, err)
		}
		// Run policy normalization for display name, RP ID and public origin
		// host membership.
		normDisplay, normRPID, _, err := npPolicyConfigNormalized(p.DisplayName, p.RPID, []string{publicCanon})
		if err != nil {
			return nil, fmt.Errorf("RP profile %q: %w", p.Name, err)
		}
		p.DisplayName = normDisplay
		p.RPID = normRPID
		p.PublicOrigin = publicCanon
		// Parse and validate origin rules.
		var rules []npOriginRule
		for _, o := range p.Origins {
			rule, err := npParseOriginRule(o)
			if err != nil {
				return nil, fmt.Errorf("RP profile %q origin rule: %w", p.Name, err)
			}
			if !npHostMatchesRPID(rule.Host, normRPID) {
				return nil, fmt.Errorf("RP profile %q origin rule host %q is outside RP ID %q", p.Name, rule.Host, normRPID)
			}
			for _, existing := range allRules {
				if existing.rule.Canonical == rule.Canonical {
					return nil, fmt.Errorf("origin %q is already assigned to RP profile %q", rule.Canonical, existing.profileName)
				}
				if npOriginRulesOverlap(existing.rule, rule) {
					return nil, fmt.Errorf("origin rule %q overlaps RP profile %q rule %q", rule.Canonical, existing.profileName, existing.rule.Canonical)
				}
			}
			// Also check duplicates/overlaps within this profile.
			for _, own := range rules {
				if own.Canonical == rule.Canonical {
					return nil, fmt.Errorf("origin %q is already assigned to RP profile %q", rule.Canonical, p.Name)
				}
				if npOriginRulesOverlap(own, rule) {
					return nil, fmt.Errorf("origin rule %q overlaps RP profile %q rule %q", rule.Canonical, p.Name, own.Canonical)
				}
			}
			rules = append(rules, rule)
			allRules = append(allRules, ownedRule{profileName: p.Name, rule: rule})
		}
		// Public origin must match at least one allowed origin rule.
		matched := false
		for _, r := range rules {
			ok, err := r.Matches(publicCanon)
			if err != nil {
				return nil, fmt.Errorf("RP profile %q: %w", p.Name, err)
			}
			if ok {
				matched = true
				break
			}
		}
		if !matched {
			return nil, fmt.Errorf("RP profile %q public origin must match an allowed origin rule", p.Name)
		}
		// Store canonical origin strings.
		canonOrigins := make([]string, len(rules))
		for j, r := range rules {
			canonOrigins[j] = r.Canonical
		}
		p.Origins = canonOrigins
		profiles[i] = p
	}
	out.RPProfiles = profiles
	return &out, nil
}

// ---------------------------------------------------------------------------
// WebAuthn credential JSON handling (minimal structural validation)
// ---------------------------------------------------------------------------

type npCredentialFlags struct {
	UserPresent    bool `json:"userPresent"`
	UserVerified   bool `json:"userVerified"`
	BackupEligible bool `json:"backupEligible"`
	BackupState    bool `json:"backupState"`
}

type npCredentialAuthenticator struct {
	AAGUID       string `json:"aaguid,omitempty"`
	SignCount    uint32 `json:"signCount,omitempty"`
	Attachment   string `json:"attachment,omitempty"`
	CloneWarning bool   `json:"cloneWarning,omitempty"`
}

type npCredentialAttestation struct {
	ClientDataJSON    []byte   `json:"clientDataJSON,omitempty"`
	ClientDataHash    []byte   `json:"clientDataHash,omitempty"`
	AuthenticatorData []byte   `json:"authenticatorData,omitempty"`
	PublicKey         []byte   `json:"publicKey,omitempty"`
	Transports        []string `json:"transports,omitempty"`
	Format            string   `json:"format,omitempty"`
	AttestationObject []byte   `json:"attestationObject,omitempty"`
}

type npCredential struct {
	ID                []byte                    `json:"id"`
	PublicKey         []byte                    `json:"publicKey"`
	AttestationType   string                    `json:"attestationType"`
	AttestationFormat string                    `json:"attestationFormat,omitempty"`
	Transport         []string                  `json:"transport,omitempty"`
	Flags             npCredentialFlags         `json:"flags"`
	Authenticator     npCredentialAuthenticator `json:"authenticator"`
	Attestation       npCredentialAttestation   `json:"attestation"`
	Extensions        map[string]any            `json:"extensions,omitempty"`
}

// npDecodeCredentialJSON parses a stored credential object, verifying the id
// matches the canonical credentialId and that a supported COSE public key is
// present.
func npDecodeCredentialJSON(credJSON []byte, credentialID string) (*npCredential, error) {
	trimmed := bytes.TrimSpace(credJSON)
	if len(trimmed) == 0 {
		return nil, errors.New("native Passkey credential is invalid")
	}
	var c npCredential
	if err := npDecodeJSONStrict(trimmed, &c); err != nil {
		return nil, err
	}
	idRaw, ok := npNormalizeCredentialIDBytes(c.ID)
	if !ok || base64.RawURLEncoding.EncodeToString(idRaw) != credentialID {
		return nil, errors.New("native Passkey credential is invalid")
	}
	if len(c.PublicKey) == 0 {
		return nil, errors.New("native Passkey credential is invalid")
	}
	if _, err := npParseCOSEPublicKey(c.PublicKey); err != nil {
		return nil, err
	}
	return &c, nil
}

// npNormalizeCredentialID canonicalizes any standard/base64url encoding into
// unpadded base64url; rejects ids outside 1..1023 bytes.
func npNormalizeCredentialID(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	var b []byte
	var err error
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		b, err = enc.DecodeString(s)
		if err == nil {
			break
		}
	}
	if err != nil {
		return "", false
	}
	out, ok := npNormalizeCredentialIDBytes(b)
	if !ok {
		return "", false
	}
	return base64.RawURLEncoding.EncodeToString(out), true
}

func npNormalizeCredentialIDBytes(b []byte) ([]byte, bool) {
	if len(b) < 1 || len(b) > 1023 {
		return nil, false
	}
	return b, true
}

// npParseCOSEPublicKey minimally validates a COSE EC2 P-256 public key.
func npParseCOSEPublicKey(data []byte) (*ecdsa.PublicKey, error) {
	// Support only the common uncompressed COSE EC2 key form (COSE key encoded
	// as CBOR map with kty=2, crv=1, x=-2, y=-3).
	m, err := npDecodeCBORMap(data)
	if err != nil {
		return nil, errors.New("native Passkey credential is invalid")
	}
	kty, _ := m[1].(int64)
	crv, _ := m[-1].(int64)
	x, _ := m[-2].([]byte)
	y, _ := m[-3].([]byte)
	if kty != 2 || crv != 1 || len(x) != 32 || len(y) != 32 {
		return nil, errors.New("native Passkey credential is invalid")
	}
	xBig := new(big.Int).SetBytes(x)
	yBig := new(big.Int).SetBytes(y)
	pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: xBig, Y: yBig}
	if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
		return nil, errors.New("native Passkey credential is invalid")
	}
	return pub, nil
}

// ---------------------------------------------------------------------------
// Tiny JSON/CBOR helpers
// ---------------------------------------------------------------------------

func npDecodeJSONStrict(data []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	return nil
}

// assertPublicKeyThumbprint provides a deterministic sha256 thumbprint helper
// used by proof maps if needed.
func npPublicKeyThumbprint(credJSON []byte) string {
	sum := sha256.Sum256(credJSON)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// CBOR minimal map decoder for integer-keyed maps (COSE keys).
func npDecodeCBORMap(data []byte) (map[int64]any, error) {
	pos := 0
	readHead := func() (major byte, val uint64, ok bool) {
		if pos >= len(data) {
			return 0, 0, false
		}
		ib := data[pos]
		pos++
		major = ib >> 5
		ai := ib & 0x1f
		switch {
		case ai < 24:
			return major, uint64(ai), true
		case ai == 24:
			if pos+1 > len(data) {
				return 0, 0, false
			}
			v := uint64(data[pos])
			pos++
			return major, v, true
		case ai == 25:
			if pos+2 > len(data) {
				return 0, 0, false
			}
			v := binary.BigEndian.Uint16(data[pos:])
			pos += 2
			return major, uint64(v), true
		case ai == 26:
			if pos+4 > len(data) {
				return 0, 0, false
			}
			v := binary.BigEndian.Uint32(data[pos:])
			pos += 4
			return major, uint64(v), true
		case ai == 27:
			if pos+8 > len(data) {
				return 0, 0, false
			}
			v := binary.BigEndian.Uint64(data[pos:])
			pos += 8
			return major, v, true
		default:
			return 0, 0, false
		}
	}
	var readItem func() (any, error)
	readItem = func() (any, error) {
		if pos >= len(data) {
			return nil, errors.New("eof")
		}
		major, val, ok := readHead()
		if !ok {
			return nil, errors.New("cbor")
		}
		switch major {
		case 0:
			return int64(val), nil
		case 1:
			return -1 - int64(val), nil
		case 2:
			if pos+int(val) > len(data) {
				return nil, errors.New("cbor")
			}
			b := append([]byte(nil), data[pos:pos+int(val)]...)
			pos += int(val)
			return b, nil
		case 3:
			if pos+int(val) > len(data) {
				return nil, errors.New("cbor")
			}
			s := string(data[pos : pos+int(val)])
			pos += int(val)
			return s, nil
		case 4:
			arr := make([]any, 0, int(val))
			for i := uint64(0); i < val; i++ {
				it, err := readItem()
				if err != nil {
					return nil, err
				}
				arr = append(arr, it)
			}
			return arr, nil
		case 5:
			m := map[any]any{}
			for i := uint64(0); i < val; i++ {
				k, err := readItem()
				if err != nil {
					return nil, err
				}
				v, err := readItem()
				if err != nil {
					return nil, err
				}
				switch kk := k.(type) {
				case int64:
					m[kk] = v
				case string:
					m[kk] = v
				}
			}
			return m, nil
		case 6:
			return readItem()
		case 7:
			switch val {
			case 20:
				return false, nil
			case 21:
				return true, nil
			case 22, 23:
				return nil, nil
			}
			return nil, errors.New("cbor")
		default:
			return nil, errors.New("cbor")
		}
	}
	item, err := readItem()
	if err != nil {
		return nil, err
	}
	m, ok := item.(map[any]any)
	if !ok {
		return nil, errors.New("cbor")
	}
	out := map[int64]any{}
	for k, v := range m {
		ik, ok := k.(int64)
		if !ok {
			return nil, errors.New("cbor")
		}
		out[ik] = v
	}
	return out, nil
}
