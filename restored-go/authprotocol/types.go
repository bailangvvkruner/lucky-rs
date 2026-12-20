// Package authprotocol holds the third-party authentication configuration and
// account types. The package name is part of the observable JSON binding error
// messages (authprotocol.Config, AuthUser.LocalPasskey, ...).
package authprotocol

// LocalPasskeyIdentity mirrors the local passkey payload accepted by the
// third-party auth manager. Passkey storage itself belongs to the
// nativepasskey module.
type LocalPasskeyIdentity struct {
	Handle       string `json:"Handle,omitempty"`
	UserHandle   string `json:"userHandle,omitempty"`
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

// AuthUser is a third-party login account binding.
type AuthUser struct {
	Key          string                `json:"Key"`
	Enable       bool                  `json:"Enable"`
	Remark       string                `json:"Remark"`
	CreateTime   int64                 `json:"CreateTime"`
	UpdateTime   int64                 `json:"UpdateTime"`
	TwoFAKey     string                `json:"TwoFAKey,omitempty"`
	Type         string                `json:"Type"`
	ID           string                `json:"ID"`
	Name         string                `json:"Name"`
	Avatar       string                `json:"Avatar"`
	EMail        string                `json:"EMail"`
	Phone        string                `json:"Phone"`
	RefreshToken string                `json:"RefreshToken,omitempty"`
	AccessToken  string                `json:"AccessToken,omitempty"`
	LocalPasskey *LocalPasskeyIdentity `json:"LocalPasskey,omitempty"`
}
