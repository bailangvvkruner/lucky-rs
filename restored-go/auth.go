package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	loginChallengeTTL = 120 * time.Second
	jwtHeaderB64      = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
)

var hexSessionRe = regexp.MustCompile(`^[0-9a-fA-F]{16,128}$`)

type loginChallenge struct {
	id      string
	nonce   string
	session string
	expires time.Time
}

type encryptedLoginPayload struct {
	Account     string `json:"account"`
	Password    string `json:"password"`
	ChallengeID string `json:"challengeId"`
	Nonce       string `json:"nonce"`
	TwoFA       string `json:"twoFA"`
	Type        string `json:"type"`
	Token       string `json:"token"`
	LocalTwoFA  string `json:"localTwoFA"`
}

type AuthManager struct {
	cfg        *ConfigManager
	privateKey *rsa.PrivateKey
	publicPEM  string

	mu          sync.Mutex
	challenges  map[string]*loginChallenge
	revoked     map[string]bool
	issued      map[string]bool
	validTokens sync.Map // token -> int64 expiry (JWT HS256 verification + claims cached)
}

type jwtClaims struct {
	Actor      string `json:"actor"`
	AuthInfo   string `json:"authInfo"`
	AuthMethod string `json:"authMethod"`
	Exp        int64  `json:"exp"`
	LoginKey   string `json:"loginkey"`
}

func newAuthManager(cfg *ConfigManager) (*AuthManager, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	pub := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	return &AuthManager{
		cfg:        cfg,
		privateKey: key,
		publicPEM:  string(pub),
		challenges: map[string]*loginChallenge{},
		revoked:    map[string]bool{},
	}, nil
}

func randomURLToken(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func randomAccountKey(n int) string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	for i := range b {
		b[i] = chars[int(raw[i])%len(chars)]
	}
	return string(b)
}

func (a *AuthManager) issueChallenge(session string) (map[string]any, int, string) {
	if !hexSessionRe.MatchString(strings.TrimSpace(session)) {
		return map[string]any{"msg": "登录会话无效，请刷新登录页面后重试。", "ret": 1}, 400, ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	for id, c := range a.challenges {
		if now.After(c.expires) {
			delete(a.challenges, id)
		}
	}
	id := randomURLToken(20)
	nonce := randomURLToken(18)
	sess := strings.ToLower(strings.TrimSpace(session))
	a.challenges[id] = &loginChallenge{id: id, nonce: nonce, session: sess, expires: now.Add(loginChallengeTTL)}
	return map[string]any{
		"binding":     "session",
		"challengeId": id,
		"expiresIn":   int(loginChallengeTTL.Seconds()),
		"nonce":       nonce,
		"publicKey":   a.publicPEM,
		"ret":         0,
	}, 200, sess
}

func (a *AuthManager) decryptLogin(challengeID, cipherText, session string) (*encryptedLoginPayload, error) {
	// The official frontend splits large RSA PKCS#1 v1.5 payloads into
	// base64 chunks joined by '.', encrypting each chunk separately.
	parts := strings.Split(strings.TrimSpace(cipherText), ".")
	var plain []byte
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(part)
		if err != nil {
			return nil, fmt.Errorf("invalid cipherText encoding")
		}
		chunk, err := rsa.DecryptPKCS1v15(rand.Reader, a.privateKey, raw)
		if err != nil {
			return nil, fmt.Errorf("decrypt failed")
		}
		plain = append(plain, chunk...)
	}
	if len(plain) == 0 {
		return nil, fmt.Errorf("empty login payload")
	}
	var p encryptedLoginPayload
	if err := json.Unmarshal(plain, &p); err != nil {
		return nil, fmt.Errorf("invalid login payload")
	}
	if p.ChallengeID != "" && p.ChallengeID != challengeID {
		return nil, fmt.Errorf("challenge mismatch")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	ch, ok := a.challenges[challengeID]
	if !ok {
		return nil, fmt.Errorf("challenge not found")
	}
	delete(a.challenges, challengeID) // one-shot challenge, like official
	if time.Now().After(ch.expires) {
		return nil, fmt.Errorf("challenge expired")
	}
	if p.Nonce != ch.nonce {
		return nil, fmt.Errorf("nonce mismatch")
	}
	if strings.ToLower(strings.TrimSpace(session)) != ch.session {
		return nil, fmt.Errorf("session mismatch")
	}
	return &p, nil
}

func (a *AuthManager) makeToken(account string) string {
	hours := a.cfg.getInt("TokenExpirationHour", 24)
	if hours <= 0 {
		hours = 24
	}
	claims := jwtClaims{
		Actor:      account,
		AuthInfo:   randomHex(32),
		AuthMethod: "password",
		Exp:        time.Now().Add(time.Duration(hours) * time.Hour).Unix(),
		LoginKey:   randomAccountKey(16),
	}
	payload, _ := json.Marshal(claims)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payload)
	signingInput := jwtHeaderB64 + "." + payloadB64
	mac := hmac.New(sha256.New, a.cfg.jwtSecretBytes())
	_, _ = mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	token := signingInput + "." + sig
	a.mu.Lock()
	if a.issued == nil {
		a.issued = map[string]bool{}
	}
	a.issued[token] = true
	a.mu.Unlock()
	return token
}

func (a *AuthManager) validateToken(token string) bool {
	if token == "" {
		return false
	}
	now := time.Now().Unix()
	if v, ok := a.validTokens.Load(token); ok {
		if exp, ok := v.(int64); ok && exp > now {
			return true
		}
		a.validTokens.Delete(token)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != jwtHeaderB64 {
		return false
	}
	signingInput := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, a.cfg.jwtSecretBytes())
	_, _ = mac.Write([]byte(signingInput))
	expected := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(parts[2])) {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var claims jwtClaims
	if err := json.Unmarshal(raw, &claims); err != nil {
		return false
	}
	if claims.Exp <= now {
		return false
	}
	a.mu.Lock()
	if a.revoked[token] {
		a.mu.Unlock()
		return false
	}
	a.validTokens.Store(token, claims.Exp)
	a.mu.Unlock()
	return true
}

func (a *AuthManager) revokeToken(token string) {
	if token == "" {
		return
	}
	a.mu.Lock()
	a.revoked[token] = true
	delete(a.issued, token)
	a.validTokens.Delete(token)
	a.mu.Unlock()
}

func (a *AuthManager) revokeAllTokens() {
	a.mu.Lock()
	for tok := range a.issued {
		a.revoked[tok] = true
	}
	a.issued = map[string]bool{}
	a.validTokens.Range(func(k, _ any) bool {
		a.validTokens.Delete(k)
		return true
	})
	a.mu.Unlock()
}

// login handles the official encrypted login flow. Returns the HTTP status and
// JSON body ready to be encoded.
func (a *AuthManager) login(challengeID, cipherText, session string) (int, map[string]any) {
	if strings.TrimSpace(cipherText) == "" {
		return 200, map[string]any{"msg": "账号或密码错误", "need2FA": false, "ret": 2}
	}
	payload, err := a.decryptLogin(challengeID, cipherText, session)
	if err != nil {
		// Match the shape of the official failure responses.
		msg := "加密登录请求无效。"
		if strings.Contains(err.Error(), "challenge") {
			msg = "登录挑战不存在、已使用或过期后已被清理"
		} else if strings.Contains(err.Error(), "session") {
			msg = "缺少短期登录会话凭据，前端或代理未传递会话请求头"
		}
		return 200, map[string]any{"msg": msg, "need2FA": false, "ret": 1}
	}
	if !a.cfg.checkCredentials(payload.Account, payload.Password) {
		return 200, map[string]any{"msg": "账号或密码错误", "need2FA": false, "ret": 2}
	}
	token := a.makeToken(payload.Account)
	return 200, map[string]any{
		"frontendsetting": a.cfg.frontendSettings(),
		"msg":             "管理员后台登录成功。",
		"ret":             0,
		"safeURL":         a.cfg.getString("SafeURL"),
		"token":           token,
	}
}

func randomSecretHex() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
