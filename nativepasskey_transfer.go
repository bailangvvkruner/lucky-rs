package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	authprotocol "github.com/gdy666/lucky/authprotocol"
)

// ---------------------------------------------------------------------------
// Transfer bundle types (wire-compatible with the official export format)
// ---------------------------------------------------------------------------

const (
	npTransferTextPrefix = "LUCKY-PASSKEY-1."
	npTransferKeyPrefix  = "LPK1."
)

type npTransferBundle struct {
	Version   int                                 `json:"version"`
	CreatedAt int64                               `json:"createdAt"`
	Users     []npTransferUser                    `json:"users"`
	Profiles  []authprotocol.NativePasskeyProfile `json:"profiles"`
}

type npTransferUser struct {
	Key           string                                `json:"key"`
	Username      string                                `json:"username"`
	DisplayName   string                                `json:"displayName"`
	Email         string                                `json:"email"`
	Avatar        string                                `json:"avatar"`
	Remark        string                                `json:"remark"`
	Enabled       bool                                  `json:"enabled"`
	UserHandle    string                                `json:"userHandle"`
	RequiresTwoFA bool                                  `json:"requiresTwoFA"`
	TwoFAKey      string                                `json:"twoFAKey,omitempty"`
	Credentials   []authprotocol.LocalPasskeyCredential `json:"credentials"`
}

type npTransferSelection struct {
	UserKey        string   `json:"userKey"`
	CredentialKeys []string `json:"credentialKeys"`
	Username       *string  `json:"username,omitempty"`
	Email          *string  `json:"email,omitempty"`
}

type npTransferExportRequest struct {
	Selections   []npTransferSelection `json:"selections"`
	IncludeTwoFA bool                  `json:"includeTwoFA"`
}

type npTransferOpenRequest struct {
	Text string `json:"text"`
	Key  string `json:"key"`
}

type npTransferImportRequest struct {
	Text       string                `json:"text"`
	Key        string                `json:"key"`
	Selections []npTransferSelection `json:"selections"`
	EnableNew  bool                  `json:"enableNew"`
	Revision   string                `json:"revision"`
}

type npTransferResult struct {
	AddedProfiles      int `json:"addedProfiles"`
	RetainedProfiles   int `json:"retainedProfiles"`
	NewUsers           int `json:"newUsers"`
	AddedCredentials   int `json:"addedCredentials"`
	SkippedCredentials int `json:"skippedCredentials"`
	DisabledUsers      int `json:"disabledUsers"`
}

type npTransferProfilePreview struct {
	RPID   string                             `json:"rpId"`
	Status string                             `json:"status"`
	Source authprotocol.NativePasskeyProfile  `json:"source"`
	Target *authprotocol.NativePasskeyProfile `json:"target,omitempty"`
}

type npRevisionInput struct {
	Config   *authprotocol.NativePasskeyConfig
	Users    []*authprotocol.AuthUser
	Profiles []authprotocol.NativePasskeyProfile
}

func (m *nativePasskeyManager) transferRevisionLocked() string {
	users := m.users
	if users == nil {
		users = []*authprotocol.AuthUser{}
	}
	profiles := m.imported
	if profiles == nil {
		profiles = []authprotocol.NativePasskeyProfile{}
	}
	b, _ := json.Marshal(npRevisionInput{Config: m.config, Users: users, Profiles: profiles})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ---------------------------------------------------------------------------
// Encryption / decryption
// ---------------------------------------------------------------------------

func npSealTransfer(bundle *npTransferBundle) (keyStr, text string, err error) {
	plain, err := json.Marshal(bundle)
	if err != nil {
		return "", "", err
	}
	key := make([]byte, 32)
	if _, err = rand.Read(key); err != nil {
		return "", "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return "", "", err
	}
	aad := []byte(npTransferTextPrefix)
	sealed := gcm.Seal(append([]byte(nil), nonce...), nonce, plain, aad)
	return npTransferKeyPrefix + base64.RawURLEncoding.EncodeToString(key),
		npTransferTextPrefix + base64.RawURLEncoding.EncodeToString(sealed), nil
}

var (
	errNPTransferDecrypt = errors.New("TransferDecryptFailed")
	errNPTransferData    = errors.New("TransferDataInvalid")
	errNPTransferVersion = errors.New("TransferVersionUnsupported")
)

func npOpenTransfer(text, key string) (*npTransferBundle, error) {
	text = strings.TrimSpace(text)
	key = strings.TrimSpace(key)
	if !strings.HasPrefix(text, npTransferTextPrefix) || !strings.HasPrefix(key, npTransferKeyPrefix) {
		return nil, errNPTransferDecrypt
	}
	keyRaw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(key, npTransferKeyPrefix))
	if err != nil || len(keyRaw) != 32 {
		return nil, errNPTransferDecrypt
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(text, npTransferTextPrefix))
	if err != nil || len(raw) < 12+16 {
		return nil, errNPTransferDecrypt
	}
	block, err := aes.NewCipher(keyRaw)
	if err != nil {
		return nil, errNPTransferDecrypt
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil || len(raw) < gcm.NonceSize()+gcm.Overhead() {
		return nil, errNPTransferDecrypt
	}
	nonce := raw[:gcm.NonceSize()]
	ct := raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, []byte(npTransferTextPrefix))
	if err != nil {
		return nil, errNPTransferDecrypt
	}
	var bundle npTransferBundle
	if err := json.Unmarshal(plain, &bundle); err != nil {
		return nil, errNPTransferData
	}
	if err := npValidateTransfer(&bundle); err != nil {
		return nil, err
	}
	return &bundle, nil
}

// npValidateTransfer mirrors validateTransfer and normalizes the bundle in
// place (handles, credential ids, profiles, credential JSON).
func npValidateTransfer(bundle *npTransferBundle) error {
	if bundle.Version != 1 {
		return errNPTransferVersion
	}
	if len(bundle.Users) < 1 || len(bundle.Users) > 4096 {
		return errNPTransferData
	}
	if len(bundle.Profiles) > npMaxProfiles {
		return errNPTransferData
	}
	// Validate and normalize each profile independently. Bundle profiles are
	// not required to be unique by RP ID or origin; matching happens by RP ID
	// at preview/import time.
	if len(bundle.Profiles) > 0 {
		for i := range bundle.Profiles {
			one := authprotocol.NativePasskeyProfile{
				Key:          bundle.Profiles[i].Key,
				Enabled:      bundle.Profiles[i].Enabled,
				Name:         bundle.Profiles[i].Name,
				DisplayName:  bundle.Profiles[i].DisplayName,
				RPID:         bundle.Profiles[i].RPID,
				Origins:      append([]string(nil), bundle.Profiles[i].Origins...),
				PublicOrigin: bundle.Profiles[i].PublicOrigin,
			}
			tmp := &authprotocol.NativePasskeyConfig{
				AllowExpiredBridgeCertificate: true,
				Version:                       1,
				EnrollmentTTLSeconds:          600,
				RPProfiles:                    []authprotocol.NativePasskeyProfile{one},
			}
			norm, err := npNormalizeConfig(tmp)
			if err != nil || len(norm.RPProfiles) != 1 {
				return errNPTransferData
			}
			bundle.Profiles[i] = norm.RPProfiles[0]
		}
	}
	seenProfileKeys := map[string]bool{}
	for _, p := range bundle.Profiles {
		if strings.TrimSpace(p.Key) == "" || seenProfileKeys[p.Key] {
			return errNPTransferData
		}
		seenProfileKeys[p.Key] = true
	}
	seenHandles := map[string]bool{}
	seenUserKeys := map[string]bool{}
	seenUsernames := map[string]bool{}
	seenCredIDsAll := map[string]bool{}
	for i := range bundle.Users {
		u := &bundle.Users[i]
		u.Key = strings.TrimSpace(u.Key)
		u.Username = strings.TrimSpace(u.Username)
		u.UserHandle = strings.TrimSpace(u.UserHandle)
		u.DisplayName = strings.TrimSpace(u.DisplayName)
		u.Email = strings.TrimSpace(u.Email)
		u.TwoFAKey = strings.TrimSpace(u.TwoFAKey)
		if u.Key == "" || len(u.Key) > 256 || seenUserKeys[u.Key] {
			return errNPTransferData
		}
		seenUserKeys[u.Key] = true
		if u.Username == "" || utf8.RuneCountInString(u.Username) > npMaxUsername {
			return errNPTransferData
		}
		lowerUsername := strings.ToLower(u.Username)
		if seenUsernames[lowerUsername] {
			return errNPTransferData
		}
		seenUsernames[lowerUsername] = true
		if utf8.RuneCountInString(u.DisplayName) > npMaxDisplayName || len(u.Email) > npMaxEmailBytes || !npValidEmail(u.Email) ||
			len(u.Avatar) > npMaxAvatarBytes || utf8.RuneCountInString(u.Remark) > npMaxRemark || len(u.TwoFAKey) > npMaxTwoFAKeyBytes || !npValidTwoFAKey(u.TwoFAKey) {
			return errNPTransferData
		}
		if u.UserHandle == "" {
			return errNPTransferData
		}
		decoded, err := base64.RawURLEncoding.DecodeString(u.UserHandle)
		if err != nil || len(decoded) == 0 || base64.RawURLEncoding.EncodeToString(decoded) != u.UserHandle {
			return errNPTransferData
		}
		if seenHandles[u.UserHandle] {
			return errNPTransferData
		}
		seenHandles[u.UserHandle] = true
		if len(u.Credentials) > npMaxCredentials {
			return errNPTransferData
		}
		seenCredKeys := map[string]bool{}
		for j := range u.Credentials {
			c := &u.Credentials[j]
			c.Key = strings.TrimSpace(c.Key)
			c.Name = strings.TrimSpace(c.Name)
			c.RPID = strings.TrimSpace(c.RPID)
			c.RPProfileKey = strings.TrimSpace(c.RPProfileKey)
			if c.Key == "" || len(c.Key) > 256 || seenCredKeys[c.Key] {
				return errNPTransferData
			}
			seenCredKeys[c.Key] = true
			if utf8.RuneCountInString(c.Name) > npMaxCredentialName {
				return errNPTransferData
			}
			// Credential RP ID must be a canonical (already normalized) RP ID.
			normRPID, err := npNormalizeRPID(c.RPID)
			if err != nil || normRPID != c.RPID {
				return errNPTransferData
			}
			canonID, ok := npNormalizeCredentialID(c.CredentialID)
			if !ok {
				return errNPTransferData
			}
			c.CredentialID = canonID
			if seenCredIDsAll[canonID] {
				return errNPTransferData
			}
			seenCredIDsAll[canonID] = true
			cred, err := npDecodeCredentialJSON(c.CredentialJSON, canonID)
			if err != nil {
				return errNPTransferData
			}
			// Re-marshal via the canonical credential struct (drops zero
			// signCount and empty attestation fields, matching export).
			if cb, err := json.Marshal(cred); err == nil {
				c.CredentialJSON = cb
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------

func npCredentialForExport(raw json.RawMessage) json.RawMessage {
	var c npCredential
	if err := json.Unmarshal(raw, &c); err != nil {
		return raw
	}
	b, err := json.Marshal(&c)
	if err != nil {
		return raw
	}
	return b
}

func npTransferUserFromAuth(u *authprotocol.AuthUser, includeTwoFA bool) npTransferUser {
	tu := npTransferUser{
		Key:           u.Key,
		Username:      u.LocalPasskey.Username,
		DisplayName:   u.Name,
		Email:         u.EMail,
		Avatar:        u.Avatar,
		Remark:        u.Remark,
		Enabled:       u.Enable,
		UserHandle:    u.LocalPasskey.UserHandle,
		RequiresTwoFA: strings.TrimSpace(u.TwoFAKey) != "",
		Credentials:   []authprotocol.LocalPasskeyCredential{},
	}
	if includeTwoFA && strings.TrimSpace(u.TwoFAKey) != "" {
		tu.TwoFAKey = u.TwoFAKey
	}
	for _, c := range u.LocalPasskey.Credentials {
		cp := c
		cp.CredentialJSON = npCredentialForExport(c.CredentialJSON)
		tu.Credentials = append(tu.Credentials, cp)
	}
	return tu
}

func (m *nativePasskeyManager) handleTransferExport(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyBytes(r)
	if err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	if len(bytes.TrimSpace(body)) == 0 {
		writeNPParsedError(w, "TransferSelectionInvalid")
		return
	}
	var req npTransferExportRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(req.Selections) == 0 {
		writeNPParsedError(w, "TransferSelectionInvalid")
		return
	}
	seenUsers := map[string]bool{}
	bundle := &npTransferBundle{
		Version:   1,
		CreatedAt: time.Now().Unix(),
		Users:     []npTransferUser{},
		Profiles:  []authprotocol.NativePasskeyProfile{},
	}
	// Collect referenced profile keys while building users.
	profileKeyMap := map[string]string{}
	profileOrder := []string{}
	for _, sel := range req.Selections {
		if sel.UserKey == "" || seenUsers[sel.UserKey] {
			writeNPParsedError(w, "TransferSelectionInvalid")
			return
		}
		seenUsers[sel.UserKey] = true
		u, _ := m.findUserLocked(sel.UserKey)
		if u == nil || u.LocalPasskey == nil {
			writeNPParsedError(w, "TransferSelectionInvalid")
			return
		}
		tu := npTransferUserFromAuth(u, req.IncludeTwoFA)
		tu.Credentials = []authprotocol.LocalPasskeyCredential{}
		seenCreds := map[string]bool{}
		// If credentialKeys omitted (or empty) export no credentials.
		for _, ck := range sel.CredentialKeys {
			if ck == "" || seenCreds[ck] {
				writeNPParsedError(w, "TransferSelectionInvalid")
				return
			}
			seenCreds[ck] = true
			var found *authprotocol.LocalPasskeyCredential
			for i := range u.LocalPasskey.Credentials {
				if u.LocalPasskey.Credentials[i].Key == ck {
					found = &u.LocalPasskey.Credentials[i]
					break
				}
			}
			if found == nil {
				writeNPParsedError(w, "TransferSelectionInvalid")
				return
			}
			cp := *found
			cp.CredentialJSON = npCredentialForExport(found.CredentialJSON)
			// Map referenced profile if present in config.
			if _, mapped := profileKeyMap[cp.RPProfileKey]; !mapped {
				if p, _ := m.findProfileLocked(cp.RPProfileKey); p != nil {
					newKey := fmt.Sprintf("export-rp-%d", len(profileOrder))
					profileKeyMap[cp.RPProfileKey] = newKey
					profileOrder = append(profileOrder, cp.RPProfileKey)
				}
			}
			tu.Credentials = append(tu.Credentials, cp)
		}
		bundle.Users = append(bundle.Users, tu)
	}
	for _, srcKey := range profileOrder {
		p, _ := m.findProfileLocked(srcKey)
		if p == nil {
			continue
		}
		cp := *p
		cp.Key = profileKeyMap[srcKey]
		cp.Origins = append([]string(nil), p.Origins...)
		bundle.Profiles = append(bundle.Profiles, cp)
	}
	keyStr, text, err := npSealTransfer(bundle)
	if err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	m.addLogLocked("已导出加密 Passkey 用户数据")
	writeJSON(w, 200, map[string]any{"key": keyStr, "ret": 0, "text": text})
}

func readBodyBytes(r *http.Request) ([]byte, error) {
	body := make([]byte, 0, 1024)
	buf := make([]byte, 32*1024)
	for {
		n, err := r.Body.Read(buf)
		if n > 0 {
			body = append(body, buf[:n]...)
		}
		if err != nil {
			break
		}
	}
	return body, nil
}

// ---------------------------------------------------------------------------
// Preview
// ---------------------------------------------------------------------------

func npProfilesEqual(a, b authprotocol.NativePasskeyProfile) bool {
	if a.Enabled != b.Enabled || a.Name != b.Name || a.DisplayName != b.DisplayName || a.RPID != b.RPID || a.PublicOrigin != b.PublicOrigin {
		return false
	}
	if len(a.Origins) != len(b.Origins) {
		return false
	}
	for i := range a.Origins {
		if a.Origins[i] != b.Origins[i] {
			return false
		}
	}
	return true
}

func npProfilePreviewLocked(m *nativePasskeyManager, source authprotocol.NativePasskeyProfile) npTransferProfilePreview {
	out := npTransferProfilePreview{RPID: source.RPID, Source: source}
	var target *authprotocol.NativePasskeyProfile
	if m.config != nil {
		for i := range m.config.RPProfiles {
			if m.config.RPProfiles[i].RPID == source.RPID {
				cp := m.config.RPProfiles[i]
				cp.Origins = append([]string(nil), cp.Origins...)
				target = &cp
				break
			}
		}
	}
	if target == nil {
		out.Status = "new"
		return out
	}
	out.Target = target
	if npProfilesEqual(*target, source) {
		out.Status = "retained"
	} else {
		out.Status = "different"
	}
	return out
}

func npCredentialPublicKey(raw json.RawMessage) string {
	var c npCredential
	if err := json.Unmarshal(raw, &c); err != nil {
		return ""
	}
	return string(c.PublicKey)
}

// npCredentialStatusLocked determines the preview status of a bundle
// credential for a matched target user (may be nil).
func npCredentialStatusLocked(m *nativePasskeyManager, matched *authprotocol.AuthUser, cred authprotocol.LocalPasskeyCredential) string {
	if matched != nil && matched.LocalPasskey != nil {
		for _, tc := range matched.LocalPasskey.Credentials {
			if tc.CredentialID == cred.CredentialID {
				return "duplicate"
			}
		}
	}
	for _, u := range m.users {
		if u == matched || u.LocalPasskey == nil {
			continue
		}
		for _, tc := range u.LocalPasskey.Credentials {
			if tc.CredentialID == cred.CredentialID {
				return "conflict"
			}
		}
	}
	return "new"
}

func npPreviewUserResponse(u npTransferUser) npManagementUserResponse {
	creds := []npManagementCredentialResponse{}
	for _, c := range u.Credentials {
		creds = append(creds, npManagementCredentialResponse{
			Key:          c.Key,
			Name:         c.Name,
			Enabled:      c.Enabled,
			RPProfileKey: c.RPProfileKey,
			RPID:         c.RPID,
			IDHint:       npCredentialIDHint(c.CredentialID),
			CreatedAt:    c.CreatedAt,
			Revision:     c.Revision,
		})
	}
	return npManagementUserResponse{
		Key:         u.Key,
		Enabled:     u.Enabled,
		Username:    u.Username,
		DisplayName: u.DisplayName,
		Email:       u.Email,
		Avatar:      u.Avatar,
		Remark:      u.Remark,
		HasTwoFA:    strings.TrimSpace(u.TwoFAKey) != "",
		Credentials: creds,
	}
}

func (m *nativePasskeyManager) handleTransferPreview(w http.ResponseWriter, r *http.Request) {
	var req npTransferOpenRequest
	if err := npDecodeBody(r, &req); err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	bundle, err := npOpenTransfer(req.Text, req.Key)
	if err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	profiles := make([]npTransferProfilePreview, 0, len(bundle.Profiles))
	for _, p := range bundle.Profiles {
		profiles = append(profiles, npProfilePreviewLocked(m, p))
	}
	users := make([]map[string]any, 0, len(bundle.Users))
	for _, u := range bundle.Users {
		matched := m.findUserByHandleLocked(u.UserHandle)
		status := "new"
		if matched != nil {
			status = "existing"
		}
		usernameConflict := false
		emailConflict := false
		missingTwoFA := u.RequiresTwoFA && strings.TrimSpace(u.TwoFAKey) == ""
		for _, tu := range m.users {
			if tu == matched || tu.LocalPasskey == nil {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(tu.LocalPasskey.Username), strings.TrimSpace(u.Username)) {
				usernameConflict = true
			}
			if u.Email != "" && strings.EqualFold(strings.TrimSpace(tu.EMail), strings.TrimSpace(u.Email)) {
				emailConflict = true
			}
		}
		credStatus := map[string]string{}
		for _, c := range u.Credentials {
			credStatus[c.Key] = npCredentialStatusLocked(m, matched, c)
		}
		users = append(users, map[string]any{
			"credentialStatus": credStatus,
			"emailConflict":    emailConflict,
			"missingTwoFA":     missingTwoFA,
			"status":           status,
			"user":             npPreviewUserResponse(u),
			"usernameConflict": usernameConflict,
		})
	}
	writeJSON(w, 200, map[string]any{
		"profiles": profiles,
		"ret":      0,
		"revision": m.transferRevisionLocked(),
		"users":    users,
	})
}

// ---------------------------------------------------------------------------
// Import
// ---------------------------------------------------------------------------

func npValidateImportedUserSelection(m *nativePasskeyManager, bundleUser npTransferUser, sel npTransferSelection, matched *authprotocol.AuthUser, pendingUsernames map[string]bool, pendingEmails map[string]bool) (string, string, error) {
	username := bundleUser.Username
	if sel.Username != nil {
		username = *sel.Username
	}
	username = strings.TrimSpace(username)
	email := bundleUser.Email
	if sel.Email != nil {
		email = *sel.Email
	}
	email = strings.TrimSpace(email)
	if username == "" {
		return "", "", errors.New("UsernameCannotBeEmpty")
	}
	if utf8.RuneCountInString(username) > npMaxUsername {
		return "", "", errors.New("UsernameIsTooLong")
	}
	if len(email) > npMaxEmailBytes {
		return "", "", errors.New("EMailIsTooLong")
	}
	if !npValidEmail(email) {
		return "", "", errors.New("EMailFormatError")
	}
	// Uniqueness against target users (excluding matched existing user).
	for _, tu := range m.users {
		if tu == matched || tu.LocalPasskey == nil {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(tu.LocalPasskey.Username), username) {
			return "", "", errors.New("UsernameAlreadyExists")
		}
		if email != "" && strings.EqualFold(strings.TrimSpace(tu.EMail), email) {
			return "", "", errors.New("EMailAlreadyExists")
		}
	}
	lowerName := strings.ToLower(username)
	if pendingUsernames[lowerName] {
		return "", "", errors.New("UsernameAlreadyExists")
	}
	if email != "" && pendingEmails[strings.ToLower(email)] {
		return "", "", errors.New("EMailAlreadyExists")
	}
	return username, email, nil
}

func (m *nativePasskeyManager) handleTransferImport(w http.ResponseWriter, r *http.Request) {
	var req npTransferImportRequest
	if err := npDecodeBody(r, &req); err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	bundle, err := npOpenTransfer(req.Text, req.Key)
	if err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if strings.TrimSpace(req.Revision) == "" || req.Revision != m.transferRevisionLocked() {
		writeNPParsedError(w, "TransferTargetChanged")
		return
	}
	if len(req.Selections) == 0 {
		writeNPParsedError(w, "TransferSelectionInvalid")
		return
	}
	bundleUsers := map[string]*npTransferUser{}
	for i := range bundle.Users {
		bundleUsers[bundle.Users[i].Key] = &bundle.Users[i]
	}
	// Validate selections structure.
	seenSelUsers := map[string]bool{}
	type validatedSelection struct {
		sel      npTransferSelection
		bu       *npTransferUser
		matched  *authprotocol.AuthUser
		username string
		email    string
		credKeys []string
		creds    []authprotocol.LocalPasskeyCredential
	}
	// Precompute pending new user names/emails in selection order.
	pendingNames := map[string]bool{}
	pendingEmails := map[string]bool{}
	validated := make([]validatedSelection, 0, len(req.Selections))
	newUsersCount := 0
	for _, sel := range req.Selections {
		if sel.UserKey == "" || seenSelUsers[sel.UserKey] {
			writeNPParsedError(w, "TransferSelectionInvalid")
			return
		}
		seenSelUsers[sel.UserKey] = true
		bu := bundleUsers[sel.UserKey]
		if bu == nil {
			writeNPParsedError(w, "TransferSelectionInvalid")
			return
		}
		credByKey := map[string]authprotocol.LocalPasskeyCredential{}
		for _, c := range bu.Credentials {
			credByKey[c.Key] = c
		}
		seenCred := map[string]bool{}
		credKeys := []string{}
		creds := []authprotocol.LocalPasskeyCredential{}
		for _, ck := range sel.CredentialKeys {
			if ck == "" || seenCred[ck] {
				writeNPParsedError(w, "TransferSelectionInvalid")
				return
			}
			seenCred[ck] = true
			c, ok := credByKey[ck]
			if !ok {
				writeNPParsedError(w, "TransferSelectionInvalid")
				return
			}
			credKeys = append(credKeys, ck)
			creds = append(creds, c)
		}
		matched := m.findUserByHandleLocked(bu.UserHandle)
		username, email, err := npValidateImportedUserSelection(m, *bu, sel, matched, pendingNames, pendingEmails)
		if err != nil {
			writeNPParsedError(w, err.Error())
			return
		}
		if matched == nil {
			newUsersCount++
			pendingNames[strings.ToLower(username)] = true
			if email != "" {
				pendingEmails[strings.ToLower(email)] = true
			}
		}
		validated = append(validated, validatedSelection{sel: sel, bu: bu, matched: matched, username: username, email: email, credKeys: credKeys, creds: creds})
	}
	if len(m.users)+newUsersCount > 5 {
		writeNPParsedError(w, "OnlySupportFiveUsers")
		return
	}
	// Resolve credential profiles by RP ID: existing target profile wins,
	// otherwise a bundle profile with the same RP ID is added, otherwise the
	// credential keeps the "imported" placeholder until a profile appears.
	bundleProfileByRPID := map[string]authprotocol.NativePasskeyProfile{}
	for _, p := range bundle.Profiles {
		if _, ok := bundleProfileByRPID[p.RPID]; !ok {
			bundleProfileByRPID[p.RPID] = p
		}
	}
	profileKeyByRPID := map[string]string{}
	if m.config != nil {
		for _, p := range m.config.RPProfiles {
			profileKeyByRPID[p.RPID] = p.Key
		}
	}
	usedProfileKeys := map[string]bool{}
	if m.config != nil {
		for _, p := range m.config.RPProfiles {
			usedProfileKeys[p.Key] = true
		}
	}
	addedProfiles := 0
	retainedProfiles := 0
	retainedSeen := map[string]bool{}
	newProfiles := []authprotocol.NativePasskeyProfile{}
	newProfileRPIDs := map[string]bool{}
	for _, vs := range validated {
		for _, c := range vs.creds {
			if _, exists := profileKeyByRPID[c.RPID]; exists {
				if newProfileRPIDs[c.RPID] {
					continue
				}
				if bp, ok := bundleProfileByRPID[c.RPID]; ok && !retainedSeen[bp.Key] {
					retainedSeen[bp.Key] = true
					retainedProfiles++
				}
				continue
			}
			if bp, ok := bundleProfileByRPID[c.RPID]; ok {
				if !newProfileRPIDs[c.RPID] {
					newProfileRPIDs[c.RPID] = true
					newKey := npRandomRaw(16)
					for usedProfileKeys[newKey] {
						newKey = npRandomRaw(16)
					}
					usedProfileKeys[newKey] = true
					cp := bp
					cp.Key = newKey
					cp.Origins = append([]string(nil), bp.Origins...)
					newProfiles = append(newProfiles, cp)
					profileKeyByRPID[c.RPID] = newKey
					addedProfiles++
				}
				continue
			}
			profileKeyByRPID[c.RPID] = "imported"
		}
	}
	if len(m.config.RPProfiles)+len(newProfiles) > npMaxProfiles {
		writeNPParsedError(w, "TransferRPProfileLimit")
		return
	}
	if len(newProfiles) > 0 {
		candidate := npCloneConfig(m.config)
		candidate.RPProfiles = append(candidate.RPProfiles, newProfiles...)
		norm, err := npNormalizeConfig(candidate)
		if err != nil {
			writeNPParsedError(w, err.Error())
			return
		}
		m.config = norm
	}
	// Validate credential conflicts and count skipped duplicates before mutation.
	type pendingCred struct {
		cred      authprotocol.LocalPasskeyCredential
		sourceKey string
		rpID      string
		duplicate bool
	}
	type pendingUser struct {
		vs       *validatedSelection
		existing bool
		creds    []pendingCred
	}
	pendings := make([]pendingUser, 0, len(validated))
	skipped := 0
	addedCreds := 0
	for i := range validated {
		vs := &validated[i]
		pu := pendingUser{vs: vs, existing: vs.matched != nil}
		for _, c := range vs.creds {
			status := npCredentialStatusLocked(m, vs.matched, c)
			switch status {
			case "duplicate":
				skipped++
				pu.creds = append(pu.creds, pendingCred{cred: c, sourceKey: vs.bu.Key, rpID: c.RPID, duplicate: true})
			case "conflict":
				writeNPParsedError(w, "TransferCredentialConflict")
				return
			case "new":
				pu.creds = append(pu.creds, pendingCred{cred: c, sourceKey: vs.bu.Key, rpID: c.RPID})
				addedCreds++
			}
		}
		pendings = append(pendings, pu)
	}
	// All checks passed: apply mutations.
	// Rebind placeholder credentials to any matching configured RP profile.
	for _, u := range m.users {
		if u.LocalPasskey == nil {
			continue
		}
		for i := range u.LocalPasskey.Credentials {
			cc := &u.LocalPasskey.Credentials[i]
			if cc.RPProfileKey == "imported" {
				if pk, ok := profileKeyByRPID[cc.RPID]; ok && pk != "imported" {
					cc.RPProfileKey = pk
				}
			}
		}
	}
	// 2. Users and credentials.
	now := time.Now().UnixNano()
	newUsers := 0
	disabledUsers := 0
	for _, pu := range pendings {
		vs := pu.vs
		if pu.existing {
			target := vs.matched
			addedForUser := 0
			for _, pc := range pu.creds {
				if pc.duplicate {
					continue
				}
				c := pc.cred
				c.Key = npRandomRaw(16)
				c.RPProfileKey = profileKeyByRPID[pc.rpID]
				c.Source = authprotocol.NativePasskeySource{Kind: "imported", SourceUserKey: pc.sourceKey}
				c.Revision = 1
				if cb, err := json.Marshal(npCredentialFromJSON(c.CredentialJSON)); err == nil {
					c.CredentialJSON = cb
				}
				target.LocalPasskey.Credentials = append(target.LocalPasskey.Credentials, c)
				addedForUser++
				addedCreds++
			}
			if addedForUser > 0 {
				target.LocalPasskey.Revision++
				target.UpdateTime = now
			}
			continue
		}
		// New user.
		bu := vs.bu
		missingTwoFA := bu.RequiresTwoFA && strings.TrimSpace(bu.TwoFAKey) == ""
		enable := req.EnableNew && bu.Enabled && !missingTwoFA
		userKey := npRandomRaw(16)
		for {
			if existing, _ := m.findUserLocked(userKey); existing == nil {
				break
			}
			userKey = npRandomRaw(16)
		}
		creds := []authprotocol.LocalPasskeyCredential{}
		for _, pc := range pu.creds {
			if pc.duplicate {
				continue
			}
			c := pc.cred
			c.Key = npRandomRaw(16)
			c.RPProfileKey = profileKeyByRPID[pc.rpID]
			c.Source = authprotocol.NativePasskeySource{Kind: "imported", SourceUserKey: pc.sourceKey}
			c.Revision = 1
			if cb, err := json.Marshal(npCredentialFromJSON(c.CredentialJSON)); err == nil {
				c.CredentialJSON = cb
			}
			creds = append(creds, c)
		}
		u := &authprotocol.AuthUser{
			Key:        userKey,
			Enable:     enable,
			Remark:     bu.Remark,
			CreateTime: now,
			UpdateTime: now,
			TwoFAKey:   bu.TwoFAKey,
			LocalPasskey: &authprotocol.LocalPasskeyIdentity{
				Version:     1,
				Username:    vs.username,
				UserHandle:  bu.UserHandle,
				Credentials: creds,
				Source:      authprotocol.NativePasskeySource{Kind: "imported", SourceUserKey: bu.Key},
				Revision:    1,
			},
			Type:   "local",
			ID:     userKey,
			Name:   bu.DisplayName,
			Avatar: bu.Avatar,
			EMail:  vs.email,
		}
		m.users = append(m.users, u)
		newUsers++
		if !enable {
			disabledUsers++
		}
	}
	if err := m.saveLocked(); err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	m.addLogLocked("已导入 Passkey 用户数据")
	writeJSON(w, 200, map[string]any{
		"result": npTransferResult{
			AddedProfiles:      addedProfiles,
			RetainedProfiles:   retainedProfiles,
			NewUsers:           newUsers,
			AddedCredentials:   addedCreds,
			SkippedCredentials: skipped,
			DisabledUsers:      disabledUsers,
		},
		"ret": 0,
	})
}

func npCredentialFromJSON(raw json.RawMessage) *npCredential {
	var c npCredential
	if err := json.Unmarshal(raw, &c); err != nil {
		return &npCredential{}
	}
	return &c
}

// npValidatePersistedUser checks loaded LKCF local users for structural
// validity.
func npValidatePersistedUser(u *authprotocol.AuthUser) error {
	if u == nil || u.LocalPasskey == nil {
		return errors.New("invalid local Passkey user")
	}
	lp := u.LocalPasskey
	if strings.TrimSpace(lp.Username) == "" {
		return errors.New("invalid local Passkey user")
	}
	if strings.TrimSpace(lp.UserHandle) == "" {
		return errors.New("local Passkey identity is missing")
	}
	for i := range lp.Credentials {
		c := &lp.Credentials[i]
		if c.CredentialID == "" || len(c.CredentialJSON) == 0 || strings.TrimSpace(c.RPProfileKey) == "" {
			return errors.New("NativePasskeyEntryInvalid")
		}
		if _, err := npDecodeCredentialJSON(c.CredentialJSON, c.CredentialID); err != nil {
			return err
		}
	}
	return nil
}
