package main

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const defaultACMENameservers = "doh@doh.pub\ndefault\ndoh@223.5.5.5\ndoh@1.1.1.1"

type sslCheckTime struct {
	Second int `json:"Second"`
	Minute int `json:"Minute"`
	Hour   int `json:"Hour"`
}

type sslCertificate struct {
	Key                  string         `json:"Key"`
	Remark               string         `json:"Remark"`
	Enable               bool           `json:"Enable"`
	AddFrom              string         `json:"AddFrom"`
	ExtParams            map[string]any `json:"ExtParams"`
	CertBase64           string         `json:"CertBase64"`
	KeyBase64            string         `json:"KeyBase64"`
	IssuerCertificate    string         `json:"IssuerCertificate"`
	MappingToPath        bool           `json:"MappingToPath"`
	MappingPath          string         `json:"MappingPath"`
	MappingChangeScript  string         `json:"MappingChangeScript"`
	AllSyncClient        bool           `json:"AllSyncClient"`
	SyncClientList       []string       `json:"SyncClientList"`
	AddTime              string         `json:"AddTime"`
	UpdateTime           string         `json:"UpdateTime"`
	AcmeErrorMsg         string         `json:"AcmeErrorMsg"`
	ACMEing              bool           `json:"ACMEing"`
	ACMECancelingProcess bool           `json:"ACMECancelingProcess"`
	SyncInfo             any            `json:"SyncInfo"`
	// computed, not persisted
	CertsInfo *sslCertsInfo `json:"-"`
}

type sslCertsInfo struct {
	Domains       []string `json:"Domains"`
	NotBeforeTime string   `json:"NotBeforeTime"`
	NotAfterTime  string   `json:"NotAfterTime"`
	MD5           string   `json:"MD5"`
	SHA1          string   `json:"SHA1"`
	SHA256        string   `json:"SHA256"`
	SerialNumber  string   `json:"SerialNumber"`
	SAN           string   `json:"SAN"`
	SANs          []string `json:"SANs"`
}

type sslLogLine struct {
	Time    string `json:"time"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

type sslLogBuffer struct {
	Logs []sslLogLine `json:"logs"`
}

type sslSettings struct {
	DefaultCertificateKey            string       `json:"DefaultCertificateKey"`
	AutoSelectIPCertificate          bool         `json:"AutoSelectIPCertificate"`
	SyncClientList                   any          `json:"SyncClientList"`
	SyncClientRevision               string       `json:"SyncClientRevision"`
	GlobalPrivateKey                 string       `json:"GlobalPrivateKey"`
	DefaultACMEEMail                 string       `json:"DefaultACMEEMail"`
	ACMERecursiveNameservers         string       `json:"ACMERecursiveNameservers"`
	CertificateCheckTime             sslCheckTime `json:"CertificateCheckTime"`
	RenewalThresholdDays             int          `json:"RenewalThresholdDays"`
	ShortlivedRenewalThresholdHours  int          `json:"ShortlivedRenewalThresholdHours"`
	ShortlivedCheckTimesPerDay       int          `json:"ShortlivedCheckTimesPerDay"`
	ConfVer                          int          `json:"ConfVer"`
}

type sslManager struct {
	mu       sync.Mutex
	dir      string
	path     string
	certs    []*sslCertificate
	settings sslSettings
	logs     map[string][]sslLogLine
}

func generateECPrivateKeyPEM() string {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return ""
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}

func newSSLManager(dataDir string) *sslManager {
	m := &sslManager{
		dir:  dataDir,
		path: filepath.Join(dataDir, "lucky_ssl.lkcf"),
		logs: map[string][]sslLogLine{},
	}
	m.settings = sslSettings{
		AutoSelectIPCertificate:         true,
		GlobalPrivateKey:                generateECPrivateKeyPEM(),
		DefaultACMEEMail:                "nyrwqcbo@acme.lucky666.cn",
		ACMERecursiveNameservers:        defaultACMENameservers,
		CertificateCheckTime:            sslCheckTime{Second: 6, Minute: 6, Hour: 5},
		RenewalThresholdDays:            30,
		ShortlivedRenewalThresholdHours: 24,
		ShortlivedCheckTimesPerDay:      4,
		ConfVer:                         5,
	}
	m.settings.SyncClientRevision = m.computeRevisionLocked()
	if b, err := os.ReadFile(m.path); err == nil {
		if plain, err := decodeLKCF(b); err == nil {
			m.loadLocked(plain)
		}
	}
	m.recomputeAllLocked()
	m.settings.SyncClientRevision = m.computeRevisionLocked()
	return m
}

func (m *sslManager) loadLocked(plain []byte) {
	var raw struct {
		SSLCertficateList               []*sslCertificate `json:"SSLCertficateList"`
		SyncClientList                  any               `json:"SyncClientList"`
		GlobalPrivateKeyStr             string            `json:"GlobalPrivateKeyStr"`
		ACMEDefaultEmail                string            `json:"ACMEDefaultEmail"`
		ACMERecursiveNameservers        string            `json:"ACMERecursiveNameservers"`
		CertificateCheckTime            *sslCheckTime     `json:"CertificateCheckTime"`
		ConfVer                         int               `json:"ConfVer"`
		RenewalThresholdDays            int               `json:"RenewalThresholdDays"`
		ShortlivedRenewalThresholdHours int               `json:"ShortlivedRenewalThresholdHours"`
		ShortlivedCheckTimesPerDay      int               `json:"ShortlivedCheckTimesPerDay"`
		// additional restored fields
		DefaultCertificateKey   string `json:"DefaultCertificateKey"`
		AutoSelectIPCertificate *bool  `json:"AutoSelectIPCertificate"`
	}
	if json.Unmarshal(plain, &raw) != nil {
		return
	}
	m.certs = raw.SSLCertficateList
	for _, c := range m.certs {
		if c.ExtParams == nil {
			c.ExtParams = map[string]any{}
		}
		if c.SyncClientList == nil {
			c.SyncClientList = []string{}
		}
	}
	m.settings.SyncClientList = raw.SyncClientList
	if raw.GlobalPrivateKeyStr != "" {
		m.settings.GlobalPrivateKey = raw.GlobalPrivateKeyStr
	}
	if raw.ACMEDefaultEmail != "" {
		m.settings.DefaultACMEEMail = raw.ACMEDefaultEmail
	}
	if raw.ACMERecursiveNameservers != "" {
		m.settings.ACMERecursiveNameservers = raw.ACMERecursiveNameservers
	}
	if raw.ConfVer > 0 {
		m.settings.ConfVer = raw.ConfVer
	}
	if raw.CertificateCheckTime != nil {
		m.settings.CertificateCheckTime = *raw.CertificateCheckTime
	}
	if raw.RenewalThresholdDays > 0 {
		m.settings.RenewalThresholdDays = raw.RenewalThresholdDays
	}
	if raw.ShortlivedRenewalThresholdHours > 0 {
		m.settings.ShortlivedRenewalThresholdHours = raw.ShortlivedRenewalThresholdHours
	}
	if raw.ShortlivedCheckTimesPerDay > 0 {
		m.settings.ShortlivedCheckTimesPerDay = raw.ShortlivedCheckTimesPerDay
	}
	m.settings.DefaultCertificateKey = raw.DefaultCertificateKey
	if raw.AutoSelectIPCertificate != nil {
		m.settings.AutoSelectIPCertificate = *raw.AutoSelectIPCertificate
	}
}

func (m *sslManager) saveLocked() error {
	raw := map[string]any{
		"SSLCertficateList":               m.certsOrNilLocked(),
		"SyncClientList":                  m.settings.SyncClientList,
		"GlobalPrivateKeyStr":             m.settings.GlobalPrivateKey,
		"ACMEDefaultEmail":                m.settings.DefaultACMEEMail,
		"ACMERecursiveNameservers":        m.settings.ACMERecursiveNameservers,
		"CertificateCheckTime":            m.settings.CertificateCheckTime,
		"ConfVer":                         5,
		"RenewalThresholdDays":            m.settings.RenewalThresholdDays,
		"ShortlivedRenewalThresholdHours": m.settings.ShortlivedRenewalThresholdHours,
		"ShortlivedCheckTimesPerDay":      m.settings.ShortlivedCheckTimesPerDay,
		"SecurityConfig":                   map[string]any{"twoFAEnable": false, "twoFAKey": "", "twoFASecret": "", "serverAuthInfo": ""},
		"DefaultCertificateKey":            m.settings.DefaultCertificateKey,
		"AutoSelectIPCertificate":          m.settings.AutoSelectIPCertificate,
	}
	b, _ := json.MarshalIndent(raw, "", "  ")
	return writeLKCFFile(m.path, append(b, '\n'))
}

func (m *sslManager) certsOrNilLocked() any {
	if len(m.certs) == 0 {
		return nil
	}
	return m.certs
}

func (m *sslManager) computeRevisionLocked() string {
	type opt struct {
		Key   string
		Order int
	}
	arr := []opt{}
	for i, c := range m.certs {
		arr = append(arr, opt{c.Key, i})
	}
	b, _ := json.Marshal(map[string]any{
		"certs": arr, "sync": m.settings.SyncClientList,
		"default": m.settings.DefaultCertificateKey,
	})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (m *sslManager) findLocked(key string) int {
	for i, c := range m.certs {
		if c.Key == key {
			return i
		}
	}
	return -1
}

func randomKey(n int) string {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(alpha))))
		if err != nil {
			b[i] = alpha[i%len(alpha)]
		} else {
			b[i] = alpha[idx.Int64()]
		}
	}
	return string(b)
}

func b64PEMToDER(b64 string) ([]byte, []byte, error) {
	// CertBase64 is base64 of PEM bytes; accept raw PEM too.
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, nil, fmt.Errorf("CertBase64DecodeError: %s", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, nil, fmt.Errorf("CertBase64DecodeError: invalid PEM")
	}
	return block.Bytes, raw, nil
}

func parseSSLCertificate(certB64, keyB64 string) (*sslCertsInfo, error) {
	if strings.TrimSpace(certB64) == "" {
		return nil, nil
	}
	certDER, certPEM, err := b64PEMToDER(certB64)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("CertificateParseError: %s", err)
	}
	if strings.TrimSpace(keyB64) != "" {
		keyDER, _, err := b64PEMToDER(keyB64)
		if err != nil {
			return nil, fmt.Errorf("KeyBase64DecodeError: %s", err)
		}
		var pub any
		if k, e := x509.ParsePKCS8PrivateKey(keyDER); e == nil {
			switch kk := k.(type) {
			case *rsa.PrivateKey:
				pub = &kk.PublicKey
			case *ecdsa.PrivateKey:
				pub = &kk.PublicKey
			case ed25519.PrivateKey:
				pub = kk.Public()
			}
			if pub == nil {
				switch kk := k.(type) {
				case *rsa.PrivateKey:
					pub = &kk.PublicKey
				case *ecdsa.PrivateKey:
					pub = &kk.PublicKey
				case ed25519.PrivateKey:
					pub = kk.Public()
				}
			}
		} else if k, e := x509.ParsePKCS1PrivateKey(keyDER); e == nil {
			pub = &k.PublicKey
		} else if k, e := x509.ParseECPrivateKey(keyDER); e == nil {
			pub = &k.PublicKey
		} else {
			return nil, fmt.Errorf("KeyBase64DecodeError: unsupported private key")
		}
		pubDER, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil || !bytes.Equal(pubDER, cert.RawSubjectPublicKeyInfo) {
			return nil, fmt.Errorf("CertificateAndKeyMismatch")
		}
	}
	_ = certPEM
	info := &sslCertsInfo{}
	sans := []string{}
	for _, d := range cert.DNSNames {
		if d != "" {
			sans = append(sans, d)
		}
	}
	for _, ip := range cert.IPAddresses {
		sans = append(sans, ip.String())
	}
	// dedupe preserving order
	seen := map[string]bool{}
	clean := sans[:0]
	for _, s := range sans {
		if !seen[s] {
			seen[s] = true
			clean = append(clean, s)
		}
	}
	sans = clean
	if len(sans) == 0 && cert.Subject.CommonName != "" {
		sans = append(sans, cert.Subject.CommonName)
	}
	info.Domains = append([]string(nil), sans...)
	info.SANs = append([]string(nil), sans...)
	info.SAN = strings.Join(sans, ",")
	info.NotBeforeTime = cert.NotBefore.UTC().Format("2006-01-02 15:04:05")
	info.NotAfterTime = cert.NotAfter.UTC().Format("2006-01-02 15:04:05")
	md5v := md5.Sum(cert.Raw)
	sha1v := sha1.Sum(cert.Raw)
	sha256v := sha256.Sum256(cert.Raw)
	info.MD5 = hex.EncodeToString(md5v[:])
	info.SHA1 = hex.EncodeToString(sha1v[:])
	info.SHA256 = hex.EncodeToString(sha256v[:])
	info.SerialNumber = cert.SerialNumber.Text(16)
	return info, nil
}

func (m *sslManager) recomputeAllLocked() {
	for _, c := range m.certs {
		if c.AddFrom == "path" {
			if info, err := m.loadPathCertificateLocked(c); err == nil {
				c.CertsInfo = info
			} else {
				c.AcmeErrorMsg = err.Error()
			}
			continue
		}
		if c.CertBase64 != "" {
			if info, err := parseSSLCertificate(c.CertBase64, c.KeyBase64); err == nil {
				c.CertsInfo = info
			}
		}
	}
}

func (m *sslManager) loadPathCertificateLocked(c *sslCertificate) (*sslCertsInfo, error) {
	certPath := ""
	keyPath := ""
	if c.ExtParams != nil {
		certPath, _ = c.ExtParams["certPath"].(string)
		keyPath, _ = c.ExtParams["keyPath"].(string)
	}
	if strings.TrimSpace(certPath) == "" {
		return nil, fmt.Errorf("CertPathCannotBeEmpty")
	}
	certBytes, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("ReadCertFileError: %s", err)
	}
	var keyBytes []byte
	if strings.TrimSpace(keyPath) != "" {
		keyBytes, err = os.ReadFile(keyPath)
		if err != nil {
			return nil, fmt.Errorf("ReadKeyFileError: %s", err)
		}
	}
	if len(keyBytes) == 0 {
		// key may be included in cert file
		keyBytes = certBytes
	}
	c.CertBase64 = base64.StdEncoding.EncodeToString(certBytes)
	c.KeyBase64 = base64.StdEncoding.EncodeToString(keyBytes)
	return parseSSLCertificate(c.CertBase64, c.KeyBase64)
}

func (m *sslManager) logLocked(key, level, msg string) {
	if key == "" {
		return
	}
	m.logs[key] = append(m.logs[key], sslLogLine{Time: time.Now().Format("2006-01-02 15:04:05"), Level: level, Message: msg})
	if len(m.logs[key]) > 500 {
		m.logs[key] = m.logs[key][len(m.logs[key])-500:]
	}
}

func (m *sslManager) listItemLocked(c *sslCertificate) map[string]any {
	return map[string]any{
		"Key": c.Key, "Remark": c.Remark, "Enable": c.Enable,
		"AddTime": c.AddTime, "CertsInfo": c.CertsInfo, "AddFrom": c.AddFrom,
		"UpdateTime": c.UpdateTime, "ExtParams": c.ExtParams,
		"MappingToPath": c.MappingToPath, "MappingPath": c.MappingPath,
		"MappingChangeScript": c.MappingChangeScript,
		"ACMEErrMsg": c.AcmeErrorMsg, "ACMEing": c.ACMEing, "ACMECancelingProcess": c.ACMECancelingProcess,
		"SyncInfo": c.SyncInfo,
	}
}

func (m *sslManager) infoMapLocked(c *sslCertificate) map[string]any {
	ext := c.ExtParams
	if ext == nil {
		ext = map[string]any{}
	}
	return map[string]any{
		"Key": c.Key, "Enable": c.Enable, "AddFrom": c.AddFrom, "ExtParams": ext,
		"Remark": c.Remark, "CertBase64": c.CertBase64, "KeyBase64": c.KeyBase64,
		"IssuerCertificate": c.IssuerCertificate, "MappingToPath": c.MappingToPath,
		"MappingPath": c.MappingPath, "MappingChangeScript": c.MappingChangeScript,
		"AddTime": c.AddTime, "UpdateTime": c.UpdateTime, "AcmeErrorMsg": c.AcmeErrorMsg,
		"SyncClientList": c.SyncClientList, "AllSyncClient": c.AllSyncClient,
	}
}

func (m *sslManager) writeMappingLocked(c *sslCertificate) {
	if !c.MappingToPath || strings.TrimSpace(c.MappingPath) == "" || c.CertsInfo == nil || len(c.CertsInfo.Domains) == 0 {
		return
	}
	certBytes, err := base64.StdEncoding.DecodeString(c.CertBase64)
	if err != nil {
		return
	}
	keyBytes, _ := base64.StdEncoding.DecodeString(c.KeyBase64)
	dir := c.MappingPath
	if st, err := os.Stat(dir); err == nil && !st.IsDir() {
		dir = filepath.Dir(dir)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	name := c.CertsInfo.Domains[0]
	if name == "" {
		name = c.Key
	}
	_ = os.WriteFile(filepath.Join(dir, name+".crt"), certBytes, 0o644)
	if len(keyBytes) > 0 {
		_ = os.WriteFile(filepath.Join(dir, name+".key"), keyBytes, 0o600)
	}
}

func (m *sslManager) handle(w http.ResponseWriter, r *http.Request, p string) {
	switch p {
	case "/api/ssl":
		m.handleRoot(w, r)
		return
	case "/api/ssl/setting":
		m.handleSetting(w, r)
		return
	case "/api/ssl/syncclients":
		m.handleSyncClients(w, r)
		return
	case "/api/ssl/credential-sources":
		writeJSON(w, 200, map[string]any{"data": []any{}, "ret": 0})
		return
	case "/api/ssl/platform/capabilities":
		writeJSON(w, 200, map[string]any{
			"capabilities": map[string]any{"supported": false, "canList": false, "canRead": false, "canWatch": false, "canWrite": false, "canUpdateDatabase": false, "canReloadServices": false},
			"ret": 0, "supported": false,
		})
		return
	case "/api/ssl/platform/certificates":
		writeJSON(w, 200, map[string]any{
			"capabilities": map[string]any{"supported": false, "canList": false, "canRead": false, "canWatch": false, "canWrite": false, "canUpdateDatabase": false, "canReloadServices": false},
			"certificates": nil, "ret": 0, "supported": false,
		})
		return
	case "/api/ssl/ip-source/capabilities":
		writeJSON(w, 200, map[string]any{"data": map[string]any{"maxAddresses": 1, "supported": true}, "ret": 0})
		return
	case "/api/ssl/ip-source/preview":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		writeJSON(w, 200, map[string]any{"ret": 0, "addresses": []any{}, "preview": ""})
		return
	case "/api/ssl/logs":
		m.handleLogs(w, r)
		return
	case "/api/ssl/lastlogs":
		writeJSON(w, 200, map[string]any{"lastLogs": nil, "ret": 0})
		return
	case "/api/ssl/download":
		m.handleDownload(w, r)
		return
	case "/api/ssl/flush":
		m.handleFlush(w, r)
		return
	case "/api/ssl/sslorderadjustment":
		m.handleOrderAdjustment(w, r)
		return
	}
	if strings.HasPrefix(p, "/api/ssl/client-auth") {
		m.handleClientAuth(w, r, p)
		return
	}
	if strings.HasPrefix(p, "/api/ssl/") {
		rest := strings.TrimPrefix(p, "/api/ssl/")
		parts := strings.Split(rest, "/")
		key, _ := url.PathUnescape(parts[0])
		if len(parts) == 1 {
			if r.Method == http.MethodGet {
				m.mu.Lock()
				i := m.findLocked(key)
				if i < 0 {
					m.mu.Unlock()
					writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + key, "ret": 2})
					return
				}
				info := m.infoMapLocked(m.certs[i])
				m.mu.Unlock()
				writeJSON(w, 200, map[string]any{"info": info, "ret": 0})
				return
			}
			if r.Method == http.MethodPut {
				m.toggleCert(w, r, key)
				return
			}
		}
		if len(parts) == 2 && parts[1] == "acmecancel" && r.Method == http.MethodDelete {
			m.mu.Lock()
			i := m.findLocked(key)
			if i < 0 {
				m.mu.Unlock()
				writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + key, "ret": 2})
				return
			}
			m.certs[i].ACMEing = false
			m.certs[i].ACMECancelingProcess = false
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"ret": 0})
			return
		}
		if len(parts) == 2 && parts[1] == "ip-check" && r.Method == http.MethodPost {
			m.mu.Lock()
			i := m.findLocked(key)
			if i < 0 {
				m.mu.Unlock()
				writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + key, "ret": 2})
				return
			}
			ext := m.certs[i].ExtParams
			isDyn := ext != nil && ext["acmeIdentifierMode"] == "dynamicIP"
			m.mu.Unlock()
			if !isDyn {
				writeJSON(w, 200, map[string]any{"msg": "DynamicIPUnavailable", "ret": 1})
				return
			}
			writeJSON(w, 200, map[string]any{"msg": "DynamicIPUnavailable", "ret": 1})
			return
		}
		writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + key, "ret": 2})
		return
	}
	writePlain(w, http.StatusNotFound, "Are you ok？")
}

func (m *sslManager) handleRoot(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		var list any
		if len(m.certs) > 0 {
			arr := make([]map[string]any, 0, len(m.certs))
			for _, c := range m.certs {
				arr = append(arr, m.listItemLocked(c))
			}
			list = arr
		}
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"list": list, "ret": 0})
	case http.MethodPost:
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "无效的配置数据", "ret": 1})
			return
		}
		c, err := m.certFromBody(body, nil)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		m.mu.Lock()
		c.Key = randomKey(16)
		for m.findLocked(c.Key) >= 0 {
			c.Key = randomKey(16)
		}
		now := time.Now().Format("2006-01-02 15:04:05")
		c.AddTime = now
		c.UpdateTime = now
		if c.AddFrom == "path" {
			if info, err := m.loadPathCertificateLocked(c); err != nil {
				writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
				return
			} else {
				c.CertsInfo = info
			}
		} else if c.CertBase64 != "" {
			info, err := parseSSLCertificate(c.CertBase64, c.KeyBase64)
			if err != nil {
				writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
				return
			}
			c.CertsInfo = info
		}
		m.certs = append(m.certs, c)
		m.writeMappingLocked(c)
		m.logLocked(c.Key, "info", "Certificate added")
		m.settings.SyncClientRevision = m.computeRevisionLocked()
		_ = m.saveLocked()
		key := c.Key
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"key": key, "ret": 0})
	case http.MethodPut:
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "无效的配置数据", "ret": 1})
			return
		}
		key := stringField(body, "Key")
		m.mu.Lock()
		i := m.findLocked(key)
		if i < 0 {
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + key, "ret": 2})
			return
		}
		old := m.certs[i]
		c, err := m.certFromBody(body, old)
		if err != nil {
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		c.Key = old.Key
		c.AddTime = old.AddTime
		c.UpdateTime = time.Now().Format("2006-01-02 15:04:05")
		if c.AddFrom == "path" {
			if info, err := m.loadPathCertificateLocked(c); err != nil {
				m.mu.Unlock()
				writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
				return
			} else {
				c.CertsInfo = info
			}
		} else if strings.TrimSpace(stringField(body, "CertBase64")) != "" {
			info, err := parseSSLCertificate(c.CertBase64, c.KeyBase64)
			if err != nil {
				m.mu.Unlock()
				writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
				return
			}
			c.CertsInfo = info
		} else {
			c.CertsInfo = old.CertsInfo
		}
		m.certs[i] = c
		m.writeMappingLocked(c)
		_ = m.saveLocked()
		m.logLocked(c.Key, "info", "Certificate updated")
		m.settings.SyncClientRevision = m.computeRevisionLocked()
		_ = m.saveLocked()
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"deployment": nil, "ret": 0})
	case http.MethodDelete:
		key := r.URL.Query().Get("key")
		m.mu.Lock()
		i := m.findLocked(key)
		if i < 0 {
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + key, "ret": 2})
			return
		}
		m.certs = append(m.certs[:i], m.certs[i+1:]...)
		delete(m.logs, key)
		if m.settings.DefaultCertificateKey == key {
			m.settings.DefaultCertificateKey = ""
		}
		_ = m.saveLocked()
		m.settings.SyncClientRevision = m.computeRevisionLocked()
		_ = m.saveLocked()
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ret": 0})
	default:
		writePlain(w, http.StatusNotFound, "Are you ok？")
	}
}

func (m *sslManager) certFromBody(body map[string]any, old *sslCertificate) (*sslCertificate, error) {
	c := &sslCertificate{
		Key: stringField(body, "Key"), Remark: stringField(body, "Remark"),
		Enable: boolField(body, "Enable"), AddFrom: stringField(body, "AddFrom"),
		CertBase64: stringField(body, "CertBase64"), KeyBase64: stringField(body, "KeyBase64"),
		IssuerCertificate: stringField(body, "IssuerCertificate"),
		MappingToPath: boolField(body, "MappingToPath"), MappingPath: stringField(body, "MappingPath"),
		MappingChangeScript: stringField(body, "MappingChangeScript"),
		AllSyncClient: boolField(body, "AllSyncClient"),
	}
	if c.AddFrom == "" {
		c.AddFrom = "file"
	}
	if c.AddFrom != "file" && c.AddFrom != "path" && c.AddFrom != "acme" && c.AddFrom != "fnos" && c.AddFrom != "platform" && c.AddFrom != "sync" {
		return nil, fmt.Errorf("UnsupportedAddFrom %s", c.AddFrom)
	}
	if ext, ok := body["ExtParams"].(map[string]any); ok && ext != nil {
		c.ExtParams = cloneMapMap(ext)
	} else if old != nil && old.ExtParams != nil {
		c.ExtParams = cloneMapMap(old.ExtParams)
	} else {
		c.ExtParams = map[string]any{}
	}
	if list, ok := body["SyncClientList"].([]any); ok {
		for _, v := range list {
			if s, ok := v.(string); ok {
				c.SyncClientList = append(c.SyncClientList, s)
			}
		}
	}
	if c.SyncClientList == nil {
		if old != nil && old.SyncClientList != nil {
			c.SyncClientList = append([]string(nil), old.SyncClientList...)
		} else {
			c.SyncClientList = []string{}
		}
	}
	if c.AddFrom == "file" {
		if c.CertBase64 != "" || c.KeyBase64 != "" {
			if _, err := parseSSLCertificate(c.CertBase64, c.KeyBase64); err != nil {
				return nil, err
			}
		} else if old == nil {
			return nil, fmt.Errorf("CertBase64CannotBeEmpty")
		}
	}
	return c, nil
}

func (m *sslManager) toggleCert(w http.ResponseWriter, r *http.Request, key string) {
	m.mu.Lock()
	i := m.findLocked(key)
	if i < 0 {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + key, "ret": 2})
		return
	}
	if e := r.URL.Query().Get("enable"); e != "" {
		m.certs[i].Enable = e == "true" || e == "1"
		m.certs[i].UpdateTime = time.Now().Format("2006-01-02 15:04:05")
	}
	_ = m.saveLocked()
	m.settings.SyncClientRevision = m.computeRevisionLocked()
	_ = m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *sslManager) handleSetting(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		m.mu.Lock()
		opts := make([]map[string]any, 0, len(m.certs))
		for _, c := range m.certs {
			domains := []string{}
			available := false
			if c.CertsInfo != nil {
				domains = append(domains, c.CertsInfo.Domains...)
				available = true
			}
			opts = append(opts, map[string]any{"key": c.Key, "remark": c.Remark, "domains": domains, "available": available})
		}
		resp := map[string]any{
			"ret": 0,
			"defaultCertificateKey": m.settings.DefaultCertificateKey,
			"autoSelectIPCertificate": m.settings.AutoSelectIPCertificate,
			"certificateOptions": opts,
			"syncClientList": m.settings.SyncClientList,
			"syncClientRevision": m.settings.SyncClientRevision,
			"syncClientEnableSupported": true,
			"globalPrivateKey": m.settings.GlobalPrivateKey,
			"defaultACMEEMail": m.settings.DefaultACMEEMail,
			"acmeRecursiveNameservers": m.settings.ACMERecursiveNameservers,
			"defaultACMERecursiveNameservers": defaultACMENameservers,
			"certificateCheckTime": m.settings.CertificateCheckTime,
			"renewalThresholdDays": m.settings.RenewalThresholdDays,
			"shortlivedRenewalThresholdHours": m.settings.ShortlivedRenewalThresholdHours,
			"shortlivedCheckTimesPerDay": m.settings.ShortlivedCheckTimesPerDay,
		}
		m.mu.Unlock()
		writeJSON(w, 200, resp)
		return
	}
	if r.Method == http.MethodPut {
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "无效的配置数据", "ret": 1})
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if rev := stringField(body, "SyncClientRevision"); rev != "" && rev != m.settings.SyncClientRevision {
			writeJSON(w, 200, map[string]any{"msg": "SyncClientRevisionConflict", "ret": 1})
			return
		}
		if ct, ok := body["CertificateCheckTime"].(map[string]any); ok {
			hour, minute, second := int(numField(ct, "Hour", 0)), int(numField(ct, "Minute", 0)), int(numField(ct, "Second", 0))
			if hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59 {
				writeJSON(w, 200, map[string]any{"msg": "InvalidCertificateCheckTime", "ret": 1})
				return
			}
			m.settings.CertificateCheckTime = sslCheckTime{Second: second, Minute: minute, Hour: hour}
		}
		if _, ok := body["GlobalPrivateKey"]; ok {
			m.settings.GlobalPrivateKey = stringField(body, "GlobalPrivateKey")
		}
		if _, ok := body["DefaultACMEEMail"]; ok {
			m.settings.DefaultACMEEMail = stringField(body, "DefaultACMEEMail")
		}
		if _, ok := body["ACMERecursiveNameservers"]; ok {
			m.settings.ACMERecursiveNameservers = stringField(body, "ACMERecursiveNameservers")
		}
		if _, ok := body["DefaultCertificateKey"]; ok {
			m.settings.DefaultCertificateKey = stringField(body, "DefaultCertificateKey")
		}
		if _, ok := body["AutoSelectIPCertificate"]; ok {
			m.settings.AutoSelectIPCertificate = boolField(body, "AutoSelectIPCertificate")
		}
		if _, ok := body["RenewalThresholdDays"]; ok {
			m.settings.RenewalThresholdDays = int(numField(body, "RenewalThresholdDays", m.settings.RenewalThresholdDays))
		}
		if _, ok := body["ShortlivedRenewalThresholdHours"]; ok {
			m.settings.ShortlivedRenewalThresholdHours = int(numField(body, "ShortlivedRenewalThresholdHours", m.settings.ShortlivedRenewalThresholdHours))
		}
		if _, ok := body["ShortlivedCheckTimesPerDay"]; ok {
			m.settings.ShortlivedCheckTimesPerDay = int(numField(body, "ShortlivedCheckTimesPerDay", m.settings.ShortlivedCheckTimesPerDay))
		}
		if v, ok := body["SyncClientList"]; ok {
			m.settings.SyncClientList = v
		}
		_ = m.saveLocked()
		m.settings.SyncClientRevision = m.computeRevisionLocked()
		_ = m.saveLocked()
		writeJSON(w, 200, map[string]any{"ret": 0})
		return
	}
	writePlain(w, http.StatusNotFound, "Are you ok？")
}

func (m *sslManager) handleSyncClients(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	list := m.settings.SyncClientList
	rev := m.settings.SyncClientRevision
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"list": list, "ret": 0, "syncClientRevision": rev})
}

func (m *sslManager) handleLogs(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	pageSize, _ := strconv.Atoi(r.URL.Query().Get("pageSize"))
	if pageSize < 1 {
		pageSize = 10
	}
	m.mu.Lock()
	all := append([]sslLogLine(nil), m.logs[key]...)
	idx := m.findLocked(key)
	isACME := idx >= 0 && m.certs[idx].AddFrom == "acme"
	m.mu.Unlock()
	if !isACME {
		all = nil
	}
	total := len(all)
	var logs any
	if total > 0 {
		sort.SliceStable(all, func(i, j int) bool { return all[i].Time > all[j].Time })
		start := (page - 1) * pageSize
		if start > total {
			start = total
		}
		end := start + pageSize
		if end > total {
			end = total
		}
		if end > start {
			logs = all[start:end]
		}
	}
	writeJSON(w, 200, map[string]any{"logs": logs, "page": page, "pageSize": pageSize, "ret": 0, "total": total})
}

func (m *sslManager) handleDownload(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	m.mu.Lock()
	i := m.findLocked(key)
	if i < 0 {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + key, "ret": 2})
		return
	}
	c := m.certs[i]
	certBytes, _ := base64.StdEncoding.DecodeString(c.CertBase64)
	keyBytes, _ := base64.StdEncoding.DecodeString(c.KeyBase64)
	name := "certificate"
	if c.CertsInfo != nil && len(c.CertsInfo.Domains) > 0 && c.CertsInfo.Domains[0] != "" {
		name = c.CertsInfo.Domains[0]
	}
	issuer, _ := base64.StdEncoding.DecodeString(c.IssuerCertificate)
	m.mu.Unlock()
	if len(certBytes) == 0 {
		writeJSON(w, 200, map[string]any{"msg": "CertificateDataEmpty", "ret": 1})
		return
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(n string, data []byte) {
		fw, _ := zw.Create(n)
		_, _ = fw.Write(data)
	}
	crt := append([]byte{}, certBytes...)
	if len(issuer) > 0 {
		crt = append(crt, issuer...)
	}
	add(name+".crt", crt)
	bundle := append([]byte{}, crt...)
	bundle = append(bundle, keyBytes...)
	add(name+".pem", bundle)
	add(name+".key", keyBytes)
	_ = zw.Close()
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name+".zip"))
	w.WriteHeader(200)
	_, _ = w.Write(buf.Bytes())
}

func (m *sslManager) handleFlush(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	key := r.URL.Query().Get("key")
	m.mu.Lock()
	defer m.mu.Unlock()
	i := m.findLocked(key)
	if i < 0 {
		writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + key, "ret": 2})
		return
	}
	c := m.certs[i]
	if c.AddFrom != "path" && c.AddFrom != "fnos" && c.AddFrom != "platform" {
		writeJSON(w, 200, map[string]any{"msg": "UnsupportedRefreshType " + c.AddFrom, "ret": 1})
		return
	}
	info, err := m.loadPathCertificateLocked(c)
	if err != nil {
		c.AcmeErrorMsg = err.Error()
		m.logLocked(c.Key, "error", err.Error())
		_ = m.saveLocked()
		writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
		return
	}
	c.CertsInfo = info
	c.AcmeErrorMsg = ""
	c.UpdateTime = time.Now().Format("2006-01-02 15:04:05")
	m.logLocked(c.Key, "info", "Certificate path refresh successful")
	_ = m.saveLocked()
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *sslManager) handleOrderAdjustment(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	body, err := readBodyMap(r)
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": "无效的配置数据", "ret": 1})
		return
	}
	// Accept Keys/KeyList/SSLCertficateList; reorder by list of keys.
	var keys []string
	for _, f := range []string{"Keys", "KeyList", "Order"} {
		if arr, ok := body[f].([]any); ok {
			for _, v := range arr {
				if s, ok := v.(string); ok {
					keys = append(keys, s)
				}
			}
		}
	}
	m.mu.Lock()
	if len(keys) > 0 {
		pos := map[string]int{}
		for i, k := range keys {
			pos[k] = i
		}
		sort.SliceStable(m.certs, func(i, j int) bool {
			pi, iok := pos[m.certs[i].Key]
			pj, jok := pos[m.certs[j].Key]
			if iok && jok {
				return pi < pj
			}
			if iok != jok {
				return iok
			}
			return false
		})
	}
	m.settings.SyncClientRevision = m.computeRevisionLocked()
	_ = m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *sslManager) handleClientAuth(w http.ResponseWriter, r *http.Request, p string) {
	rest := strings.TrimPrefix(p, "/api/ssl/client-auth")
	rest = strings.TrimPrefix(rest, "/")
	if rest == "directory" && (r.Method == http.MethodGet || r.Method == http.MethodPost) {
		writeJSON(w, 200, map[string]any{
			"directory": map[string]any{"default": map[string]any{"mode": "off"}, "domains": []any{}},
			"ret": 0,
		})
		return
	}
	if rest == "" {
		writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey client-auth", "ret": 2})
		return
	}
	writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + rest, "ret": 2})
}

// silence unused import if pkix is not needed in future edits
var _ = pkix.Name{}
