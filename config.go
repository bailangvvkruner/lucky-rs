package main

import (
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/bcrypt"
)

//go:embed data/*.json
var embeddedData embed.FS

const passwordMask = "********"

type storedConfig struct {
	Base              map[string]any `json:"base"`
	JWTSecret         string         `json:"jwtSecret"`
	AdminAccount      string         `json:"adminAccount"`
	AdminPasswordHash string         `json:"adminPasswordHash"`
	SnapshotRevision  int            `json:"snapshotRevision"`
}

type persistedState struct {
	JWTSecret        string `json:"jwtSecret"`
	SnapshotRevision int    `json:"snapshotRevision"`
}

type ConfigManager struct {
	mu           sync.RWMutex
	dataDir      string
	path         string
	statePath    string
	base         map[string]any
	jwtSecret    string
	account      string
	passwordHash string
	revision     int
}

func readEmbeddedJSON(name string) map[string]any {
	b, err := embeddedData.ReadFile("data/" + name)
	if err != nil {
		panic(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		panic(err)
	}
	return m
}

func deepCopyMap(m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// hashPassword stores bcrypt hashes compatible with the official binary.
func hashPassword(pw string) string {
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		panic(err)
	}
	return string(h)
}

func legacyHashPassword(pw string) string {
	h := sha256.Sum256([]byte("restored-go:" + pw))
	return hex.EncodeToString(h[:])
}

func verifyPassword(stored, pw string) bool {
	if stored == "" {
		return false
	}
	if strings.HasPrefix(stored, "$2a$") || strings.HasPrefix(stored, "$2b$") || strings.HasPrefix(stored, "$2y$") {
		return bcrypt.CompareHashAndPassword([]byte(stored), []byte(pw)) == nil
	}
	return legacyHashPassword(pw) == stored
}

func baseTemplate() map[string]any {
	if b, err := embeddedData.ReadFile("data/base_template.json"); err == nil {
		var m map[string]any
		if json.Unmarshal(b, &m) == nil && len(m) > 0 {
			return m
		}
	}
	tmpl := readEmbeddedJSON("baseconfigure.json")
	if base, ok := tmpl["baseconfigure"].(map[string]any); ok {
		return deepCopyMap(base)
	}
	return map[string]any{}
}

func newConfigManager(dataDir string, httpPort, httpsPort int) (*ConfigManager, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	base := baseTemplate()
	base["AdminAccount"] = "lucky"
	base["AdminPassword"] = hashPassword("lucky")
	base["AdminWebListenPort"] = httpPort
	base["AdminWebListenHttpsPort"] = httpsPort
	base["AdminWebListenTLS"] = true
	base["TokenExpirationHour"] = 24
	base["SafeURL"] = ""
	base["TimeZone"] = "Asia/Shanghai"
	base["EnableOpenToken"] = false
	base["OpenToken"] = ""
	base["OpenTokenConfirmed"] = false
	if s, ok := base["Keys"].(map[string]any); ok {
		if s["V2L"] == "" || s["V2L"] == nil {
			s["V2L"] = randomHex(64)
		}
	} else {
		base["Keys"] = map[string]any{"V2L": randomHex(64)}
	}
	if base["DeviceID"] == "" || base["DeviceID"] == nil {
		base["DeviceID"] = randomHex(32)
	}
	if base["TwoFAKey"] == "" || base["TwoFAKey"] == nil {
		base["TwoFAKey"] = strings.ToUpper(randomHex(8))
	}

	cm := &ConfigManager{
		dataDir:      dataDir,
		path:         filepath.Join(dataDir, "lucky_base.lkcf"),
		statePath:    filepath.Join(dataDir, "lucky_restored_state.json"),
		base:         base,
		account:      "lucky",
		passwordHash: base["AdminPassword"].(string),
		revision:     1,
		jwtSecret:    randomHex(32),
	}

	// Restored-only private state (JWT signing key, revision).
	if b, err := os.ReadFile(cm.statePath); err == nil {
		var st persistedState
		if json.Unmarshal(b, &st) == nil {
			if st.JWTSecret != "" {
				cm.jwtSecret = st.JWTSecret
			}
			if st.SnapshotRevision > 0 {
				cm.revision = st.SnapshotRevision
			}
		}
	}

	needsSave := false
	if b, err := os.ReadFile(cm.path); err == nil {
		plain, err := decodeLKCF(b)
		if err != nil {
			return nil, fmt.Errorf("decode %s: %w", cm.path, err)
		}
		var loaded map[string]any
		if err := json.Unmarshal(plain, &loaded); err != nil {
			return nil, fmt.Errorf("parse %s: %w", cm.path, err)
		}
		if loaded != nil {
			tmpl := baseTemplate()
			for k, v := range tmpl {
				if _, ok := loaded[k]; !ok {
					loaded[k] = v
				}
			}
			cm.base = loaded
			if acc, ok := cm.base["AdminAccount"].(string); ok && acc != "" {
				cm.account = acc
			}
			if pw, ok := cm.base["AdminPassword"].(string); ok && pw != "" && pw != passwordMask {
				cm.passwordHash = pw
			}
		}
	} else if b, err := os.ReadFile(filepath.Join(dataDir, "lucky_base.json")); err == nil {
		// Legacy restored-go JSON wrapper -> migrate into official LKCF.
		var sc storedConfig
		if err := json.Unmarshal(b, &sc); err != nil {
			return nil, fmt.Errorf("parse legacy lucky_base.json: %w", err)
		}
		if sc.Base != nil {
			cm.base = sc.Base
		}
		if sc.JWTSecret != "" {
			cm.jwtSecret = sc.JWTSecret
		}
		if sc.AdminAccount != "" {
			cm.account = sc.AdminAccount
		}
		if sc.AdminPasswordHash != "" {
			cm.passwordHash = sc.AdminPasswordHash
		}
		if sc.SnapshotRevision > 0 {
			cm.revision = sc.SnapshotRevision
		}
		needsSave = true
	}

	// Runtime overrides from env / explicit listen flags.
	if envAcc := os.Getenv("LUCKY_ADMIN_ACCOUNT"); envAcc != "" {
		cm.account = envAcc
	}
	if envPw := os.Getenv("LUCKY_ADMIN_PASSWORD"); envPw != "" {
		cm.passwordHash = hashPassword(envPw)
	}
	cm.base["AdminAccount"] = cm.account
	cm.base["AdminPassword"] = cm.passwordHash
	cm.base["AdminWebListenPort"] = httpPort
	cm.base["AdminWebListenHttpsPort"] = httpsPort
	if _, ok := cm.base["EnableOpenToken"]; !ok {
		cm.base["EnableOpenToken"] = false
	}
	if _, ok := cm.base["OpenToken"]; !ok {
		cm.base["OpenToken"] = ""
	}
	_ = needsSave
	if err := cm.saveLocked(); err != nil {
		return nil, err
	}
	return cm, nil
}

func (cm *ConfigManager) saveLocked() error {
	cm.base["AdminAccount"] = cm.account
	cm.base["AdminPassword"] = cm.passwordHash
	b, err := json.MarshalIndent(cm.base, "", "  ")
	if err != nil {
		return err
	}
	if err := writeLKCFFile(cm.path, append(b, '\n')); err != nil {
		return err
	}
	st := persistedState{JWTSecret: cm.jwtSecret, SnapshotRevision: cm.revision}
	sb, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := cm.statePath + ".tmp"
	if err := writeFileMode0600(tmp, append(sb, '\n')); err != nil {
		return err
	}
	return renameFile(tmp, cm.statePath)
}

func (cm *ConfigManager) checkCredentials(account, password string) bool {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return account == cm.account && verifyPassword(cm.passwordHash, password)
}

func (cm *ConfigManager) jwtSecretBytes() []byte {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return []byte(cm.jwtSecret)
}

func (cm *ConfigManager) getStringList(key string) []string {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	v, ok := cm.base[key]
	if !ok || v == nil {
		return nil
	}
	switch arr := v.(type) {
	case []string:
		out := make([]string, len(arr))
		copy(out, arr)
		return out
	case []any:
		out := make([]string, 0, len(arr))
		for _, it := range arr {
			if str, ok := it.(string); ok {
				out = append(out, str)
			}
		}
		return out
	}
	return nil
}

func (cm *ConfigManager) isDefaultAdminCredentials() bool {
	cm.mu.RLock()
	acc := cm.account
	hash := cm.passwordHash
	cm.mu.RUnlock()
	if acc != "666" {
		return false
	}
	if len(hash) == 60 && (strings.HasPrefix(hash, "$2a$") || strings.HasPrefix(hash, "$2b$")) {
		return bcrypt.CompareHashAndPassword([]byte(hash), []byte("666")) == nil
	}
	return false
}

func (cm *ConfigManager) effectiveAdminLoginMode() string {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	if s, ok := cm.base["AdminLoginMode"].(string); ok && strings.TrimSpace(s) != "" {
		return s
	}
	if b, ok := cm.base["AllowAllThirdAuthUsers"].(bool); ok && b {
		return "all"
	}
	return "manual"
}

func (cm *ConfigManager) getString(key string) string {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	if v, ok := cm.base[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
		return fmt.Sprint(v)
	}
	return ""
}

func (cm *ConfigManager) getBool(key string, def bool) bool {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	if v, ok := cm.base[key]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return def
}

func (cm *ConfigManager) getInt(key string, def int) int {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	if v, ok := cm.base[key]; ok {
		switch n := v.(type) {
		case float64:
			return int(n)
		case int:
			return n
		case json.Number:
			i, err := n.Int64()
			if err == nil {
				return int(i)
			}
		case string:
			if i, err := strconv.Atoi(n); err == nil {
				return i
			}
		}
	}
	return def
}

func (cm *ConfigManager) snapshotBase() map[string]any {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	out := deepCopyMap(cm.base)
	out["AdminAccount"] = cm.account
	out["AdminPassword"] = passwordMask
	return out
}

func (cm *ConfigManager) updateBase(updates map[string]any) {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	for k, v := range updates {
		switch k {
		case "AdminPassword":
			if s, ok := v.(string); ok && s != "" && s != passwordMask {
				cm.passwordHash = hashPassword(s)
			}
			cm.base[k] = cm.passwordHash
		case "AdminAccount":
			if s, ok := v.(string); ok && s != "" {
				cm.account = s
			}
			cm.base[k] = cm.account
		case "SafeURL":
			if s, ok := v.(string); ok {
				cm.base[k] = normalizeSafeURLValue(s)
			} else {
				cm.base[k] = v
			}
		default:
			cm.base[k] = v
		}
	}
	cm.revision++
	_ = cm.saveLocked()
}

func (cm *ConfigManager) resetUser() error {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	cm.account = "666"
	cm.passwordHash = hashPassword("666")
	cm.base["AdminAccount"] = cm.account
	cm.base["AdminPassword"] = cm.passwordHash
	cm.revision++
	return cm.saveLocked()
}

func (cm *ConfigManager) setConfKey(key, value string) error {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	key = strings.TrimSpace(key)
	if key == "" {
		return errors.New("empty key")
	}
	switch key {
	case "AdminAccount":
		cm.account = value
		cm.base[key] = value
	case "AdminPassword":
		cm.passwordHash = hashPassword(value)
		cm.base[key] = cm.passwordHash
	default:
		// Infer bool / int / string to keep the baseconfigure JSON types sane.
		if value == "true" || value == "false" {
			cm.base[key] = value == "true"
		} else if i, err := strconv.ParseInt(value, 10, 64); err == nil {
			cm.base[key] = i
		} else {
			cm.base[key] = value
		}
	}
	cm.revision++
	return cm.saveLocked()
}

func (cm *ConfigManager) frontendSettings() map[string]any {
	base := cm.snapshotBase()
	keys := []string{
		"Background", "BackgroundBlur", "BackgroundColor", "BackgroundImage",
		"EnableCustomBackgroundColor", "EnableCustomBackgroundImage",
		"FrontendAccent", "FrontendAccentPalette", "FrontendDisableAutoExpandLeftMenu",
		"FrontendLanguage", "FrontendTheme", "PageTitlePrefix",
	}
	out := map[string]any{}
	for _, k := range keys {
		out[k] = base[k]
	}
	loginAppearance := map[string]any{"config": base["LoginAppearance"], "css": ""}
	out["LoginAppearance"] = loginAppearance
	return out
}
