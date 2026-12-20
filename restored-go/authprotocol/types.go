// Package authprotocol holds the third-party authentication configuration and
// account types. The package name is part of the observable JSON binding error
// messages (authprotocol.Config, AuthUser.LocalPasskey, ...).
package authprotocol

import "encoding/json"

// NativePasskeySource describes where a local passkey user or credential came
// from.
type NativePasskeySource struct {
	Kind             string `json:"kind"`
	SourceInstanceID string `json:"sourceInstanceId,omitempty"`
	SourceUserKey    string `json:"sourceUserKey,omitempty"`
}

// LocalPasskeyCredential is a stored local passkey credential. CredentialJSON
// behaves as raw JSON (jsontext.Value in the original binary) so the object
// form round-trips untouched.
type LocalPasskeyCredential struct {
	Key            string              `json:"key"`
	Name           string              `json:"name"`
	Enabled        bool                `json:"enabled"`
	RPProfileKey   string              `json:"rpProfileKey"`
	RPID           string              `json:"rpId"`
	CredentialID   string              `json:"credentialId"`
	CredentialJSON json.RawMessage     `json:"credential"`
	CreatedAt      int64               `json:"createdAt"`
	Source         NativePasskeySource `json:"source"`
	Revision       uint64              `json:"revision"`
}

// LocalPasskeyIdentity is the local passkey identity attached to an AuthUser.
// The legacy Handle/CredentialID/Credential fields remain bindable for the
// third-party auth manager compatibility probes.
type LocalPasskeyIdentity struct {
	Version     int                      `json:"version"`
	Username    string                   `json:"username"`
	UserHandle  string                   `json:"userHandle"`
	Credentials []LocalPasskeyCredential `json:"credentials"`
	Source      NativePasskeySource      `json:"source"`
	Revision    uint64                   `json:"revision"`

	Handle       string `json:"Handle,omitempty"`
	DisplayName  string `json:"displayName,omitempty"`
	RPProfileKey string `json:"rpProfileKey,omitempty"`
	PublicOrigin string `json:"publicOrigin,omitempty"`
	CredentialID string `json:"credentialId,omitempty"`
	Credential   string `json:"credential,omitempty"`
}

// Config is the third-party authentication provider configuration.
type Config struct {
	GithubRedirectURI         string `json:"GithubRedirectURI"`
	GithubClientID            string `json:"GithubClientID"`
	GithubClientSecret        string `json:"-"`
	GoogleRedirectURI         string `json:"GoogleRedirectURI"`
	GoogleClientID            string `json:"GoogleClientID"`
	GoogleClientSecret        string `json:"-"`
	QQRedirectURI             string `json:"QQRedirectURI"`
	QQClientID                string `json:"QQClientID"`
	QQClientSecret            string `json:"-"`
	WeiboRedirectURI          string `json:"WeiboRedirectURI"`
	WeiboClientKey            string `json:"WeiboClientKey"`
	WeiboClientSecret         string `json:"-"`
	OIDCDisplayName           string `json:"OIDCDisplayName,omitempty"`
	OIDCRedirectURI           string `json:"OIDCRedirectURI"`
	OIDCClientID              string `json:"OIDCClientID"`
	OIDCClientSecret          string `json:"-"`
	OIDCAuthorizationEndpoint string `json:"OIDCAuthorizationEndpoint"`
	NativePasskeyBridgeURI    string `json:"NativePasskeyBridgeURI"`
}

// AuthUser is a third-party login account binding (and, for the native
// passkey module, a local passkey user).
type AuthUser struct {
	Username     string                `json:"Username,omitempty"`
	Key          string                `json:"Key"`
	Enable       bool                  `json:"Enable"`
	Remark       string                `json:"Remark"`
	CreateTime   int64                 `json:"CreateTime"`
	UpdateTime   int64                 `json:"UpdateTime"`
	TwoFAKey     string                `json:"TwoFAKey"`
	LocalPasskey *LocalPasskeyIdentity `json:"LocalPasskey,omitempty"`
	Type         string                `json:"Type"`
	ID           string                `json:"ID"`
	Name         string                `json:"Name"`
	Avatar       string                `json:"Avatar"`
	EMail        string                `json:"EMail"`
	Phone        string                `json:"Phone"`
	RefreshToken string                `json:"RefreshToken"`
	AccessToken  string                `json:"AccessToken"`

	OptionHasTwoFA bool `json:"-"`
}

// NativePasskeyProfile is a relying-party profile configured for native
// passkey authentication.
type NativePasskeyProfile struct {
	Key          string   `json:"key"`
	Enabled      bool     `json:"enabled"`
	Name         string   `json:"name"`
	DisplayName  string   `json:"displayName"`
	RPID         string   `json:"rpId"`
	Origins      []string `json:"origins"`
	PublicOrigin string   `json:"publicOrigin"`
}

// NativePasskeyConfig is the native passkey module configuration.
type NativePasskeyConfig struct {
	BridgeProfileKey              string                 `json:"bridgeProfileKey,omitempty"`
	AllowExpiredBridgeCertificate bool                   `json:"allowExpiredBridgeCertificate"`
	WebRuleKey                    string                 `json:"webRuleKey,omitempty"`
	WebSubRuleKey                 string                 `json:"webSubRuleKey,omitempty"`
	Version                       int                    `json:"version"`
	EnrollmentTTLSeconds          int                    `json:"enrollmentTtlSeconds"`
	RPProfiles                    []NativePasskeyProfile `json:"rpProfiles"`
}

// NativePasskeySnapshot is the snapshot returned by the native passkey store.
type NativePasskeySnapshot struct {
	AccountProofs    map[string]string    `json:"-"`
	CredentialProofs map[string]string    `json:"-"`
	Config           *NativePasskeyConfig `json:"config"`
	Users            []*AuthUser          `json:"users"`
}

// NativePasskeyEntry describes a reverse-proxy entry bound to the passkey
// service.
type NativePasskeyEntry struct {
	RuleKey    string   `json:"ruleKey"`
	RuleName   string   `json:"ruleName"`
	SubRuleKey string   `json:"subRuleKey"`
	Name       string   `json:"name"`
	Origins    []string `json:"origins"`
	Domains    []string `json:"domains"`
	Enabled    bool     `json:"enabled"`
	Scope      string   `json:"-"`
}

// NativePasskeyEntryContext identifies an active passkey entry.
type NativePasskeyEntryContext struct {
	RuleKey    string
	SubRuleKey string
	Scope      string
	Origin     string
}

// NativePasskeyEntryDomainsRequest updates the domains of a passkey entry.
type NativePasskeyEntryDomainsRequest struct {
	RuleKey         string   `json:"ruleKey"`
	SubRuleKey      string   `json:"subRuleKey"`
	Domains         []string `json:"domains"`
	ExpectedDomains []string `json:"expectedDomains"`
}

// NativePasskeyEntryRequest creates a passkey entry.
type NativePasskeyEntryRequest struct {
	SubRuleKey string `json:"subRuleKey"`
	RuleKey    string `json:"ruleKey"`
	Domain     string `json:"domain"`
}

// CreateLocalPasskeyUserRequest creates a local passkey user.
type CreateLocalPasskeyUserRequest struct {
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
	Email       string `json:"email"`
	Avatar      string `json:"avatar"`
	Remark      string `json:"remark"`
	Enable      bool   `json:"enable"`
	TwoFAKey    string `json:"twoFAKey"`
}

// UpdateLocalPasskeyUserRequest replaces a local passkey user.
type UpdateLocalPasskeyUserRequest struct {
	Key         string `json:"key"`
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
	Email       string `json:"email"`
	Avatar      string `json:"avatar"`
	Remark      string `json:"remark"`
	Enable      bool   `json:"enable"`
	TwoFAKey    string `json:"twoFAKey"`
}

// UpdateLocalPasskeyCredentialRequest updates credential metadata.
type UpdateLocalPasskeyCredentialRequest struct {
	UserKey       string `json:"userKey"`
	CredentialKey string `json:"credentialKey"`
	Name          string `json:"name"`
	Enabled       bool   `json:"enabled"`
}

// AddLocalPasskeyCredentialRequest adds a credential to a local user.
type AddLocalPasskeyCredentialRequest struct {
	UserKey    string                 `json:"userKey"`
	Credential LocalPasskeyCredential `json:"credential"`
}
