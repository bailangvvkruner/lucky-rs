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
)

//go:embed data/*.json
var embeddedData embed.FS

const passwordMask = "********"

type storedConfig struct {
	Base             map[string]any `json:"base"`
	JWTSecret        string         `json:"jwtSecret"`
	AdminAccount     string         `json:"adminAccount"`
	AdminPasswordHash string        `json:"adminPasswordHash"`
	SnapshotRevision int            `json:"snapshotRevision"`
}

type ConfigManager struct {
	mu       sync.RWMutex
	dataDir  string
	path     string
	base     map[string]any
	jwtSecret string
	account  string
	passwordHash string
	revision int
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

func hashPassword(pw string) string {
	h := sha256.Sum256([]byte("restored-go:" + pw))
	return hex.EncodeToString(h[:])
}

func newConfigManager(dataDir string, httpPort, httpsPort int) (*ConfigManager, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	tmpl := readEmbeddedJSON("baseconfigure.json")
	baseTmpl, _ := tmpl["baseconfigure"].(map[string]any)
	if baseTmpl == nil {
		baseTmpl = map[string]any{}
	}
	base := deepCopyMap(baseTmpl)
	base["AdminAccount"] = "lucky"
	base["AdminPassword"] = passwordMask
	base["AdminWebListenPort"] = httpPort
	base["AdminWebListenHttpsPort"] = httpsPort
	base["AdminWebListenTLS"] = true
	base["TokenExpirationHour"] = 24
	base["SafeURL"] = ""
	base["TimeZone"] = "Asia/Shanghai"
	if _, ok := base["EnableOpenToken"]; !ok {
		base["EnableOpenToken"] = false
	}
	if _, ok := base["OpenToken"]; !ok {
		base["OpenToken"] = ""
	}

	cm := &ConfigManager{
		dataDir: dataDir,
		path: filepath.Join(dataDir, "lucky_base.json"),
		base: base,
		account: "lucky",
		passwordHash: hashPassword("lucky"),
		revision: 1,
		jwtSecret: randomHex(32),
	}
	if b, err := os.ReadFile(cm.path); err == nil {
		var sc storedConfig
		if err := json.Unmarshal(b, &sc); err != nil {
			return nil, fmt.Errorf("parse %s: %w", cm.path, err)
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
	}

	// Runtime overrides from env / explicit listen flags.
	if envAcc := os.Getenv("LUCKY_ADMIN_ACCOUNT"); envAcc != "" {
		cm.account = envAcc
	}
	if envPw := os.Getenv("LUCKY_ADMIN_PASSWORD"); envPw != "" {
		cm.passwordHash = hashPassword(envPw)
	}
	cm.base["AdminAccount"] = cm.account
	cm.base["AdminPassword"] = passwordMask
	cm.base["AdminWebListenPort"] = httpPort
	cm.base["AdminWebListenHttpsPort"] = httpsPort
	if _, ok := cm.base["EnableOpenToken"]; !ok {
		cm.base["EnableOpenToken"] = false
	}
	if _, ok := cm.base["OpenToken"]; !ok {
		cm.base["OpenToken"] = ""
	}
	if err := cm.saveLocked(); err != nil {
		return nil, err
	}
	return cm, nil
}

func (cm *ConfigManager) saveLocked() error {
	sc := storedConfig{
		Base: cm.base,
		JWTSecret: cm.jwtSecret,
		AdminAccount: cm.account,
		AdminPasswordHash: cm.passwordHash,
		SnapshotRevision: cm.revision,
	}
	b, err := json.MarshalIndent(sc, "", "  ")
	if err != nil {
		return err
	}
	tmp := cm.path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, cm.path)
}

func (cm *ConfigManager) checkCredentials(account, password string) bool {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return account == cm.account && hashPassword(password) == cm.passwordHash
}

func (cm *ConfigManager) jwtSecretBytes() []byte {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return []byte(cm.jwtSecret)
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
			cm.base[k] = passwordMask
		case "AdminAccount":
			if s, ok := v.(string); ok && s != "" {
				cm.account = s
			}
			cm.base[k] = cm.account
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
	cm.base["AdminPassword"] = passwordMask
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
		cm.base[key] = passwordMask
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
