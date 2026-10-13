package handlers

import "github.com/aicr/platform/internal/models"

// Backup DTOs intentionally include encrypted credentials and password hashes.
// Database export/import is restricted to super administrators and is intended
// for disaster recovery, not for untrusted data exchange.
type databaseBackupUser struct {
	models.User
	HashedPassword string `json:"hashed_password"`
	TOTPSecret     string `json:"totp_secret"`
	GoogleSub      string `json:"google_sub"`
	MicrosoftSub   string `json:"microsoft_sub"`
}

type databaseBackupAPIToken struct {
	models.APIToken
	TokenHash string `json:"token_hash"`
	Scopes    string `json:"scopes"`
}

type databaseBackupSSHCredential struct {
	models.SSHCred
	PrivateKey string `json:"private_key"`
}

type databaseBackupGitCredential struct {
	models.GitCredential
	TokenEncrypted string `json:"token_encrypted"`
}

type databaseBackupLLMConfig struct {
	models.LLMConfig
	APIKeyEncrypted    string `json:"api_key_encrypted"`
	EmbeddingAPIKeyEnc string `json:"embedding_api_key_encrypted"`
}

type databaseBackupOAuthLoginState struct {
	models.OAuthLoginState
	State string `json:"state"`
}

func backupUsers(items []models.User) []databaseBackupUser {
	out := make([]databaseBackupUser, 0, len(items))
	for _, item := range items {
		out = append(out, databaseBackupUser{User: item, HashedPassword: item.HashedPassword, TOTPSecret: item.TOTPSecret, GoogleSub: item.GoogleSub, MicrosoftSub: item.MicrosoftSub})
	}
	return out
}

func restoreBackupUsers(items []databaseBackupUser) []models.User {
	out := make([]models.User, 0, len(items))
	for _, item := range items {
		item.User.HashedPassword = item.HashedPassword
		item.User.TOTPSecret = item.TOTPSecret
		item.User.GoogleSub = item.GoogleSub
		item.User.MicrosoftSub = item.MicrosoftSub
		out = append(out, item.User)
	}
	return out
}

func backupAPITokens(items []models.APIToken) []databaseBackupAPIToken {
	out := make([]databaseBackupAPIToken, 0, len(items))
	for _, item := range items {
		out = append(out, databaseBackupAPIToken{APIToken: item, TokenHash: item.TokenHash, Scopes: item.Scopes})
	}
	return out
}

func restoreBackupAPITokens(items []databaseBackupAPIToken) []models.APIToken {
	out := make([]models.APIToken, 0, len(items))
	for _, item := range items {
		item.APIToken.TokenHash = item.TokenHash
		item.APIToken.Scopes = item.Scopes
		out = append(out, item.APIToken)
	}
	return out
}

func backupSSHCredentials(items []models.SSHCred) []databaseBackupSSHCredential {
	out := make([]databaseBackupSSHCredential, 0, len(items))
	for _, item := range items {
		out = append(out, databaseBackupSSHCredential{SSHCred: item, PrivateKey: item.PrivateKey})
	}
	return out
}

func restoreBackupSSHCredentials(items []databaseBackupSSHCredential) []models.SSHCred {
	out := make([]models.SSHCred, 0, len(items))
	for _, item := range items {
		item.SSHCred.PrivateKey = item.PrivateKey
		out = append(out, item.SSHCred)
	}
	return out
}

func backupGitCredentials(items []models.GitCredential) []databaseBackupGitCredential {
	out := make([]databaseBackupGitCredential, 0, len(items))
	for _, item := range items {
		out = append(out, databaseBackupGitCredential{GitCredential: item, TokenEncrypted: item.TokenEncrypted})
	}
	return out
}

func restoreBackupGitCredentials(items []databaseBackupGitCredential) []models.GitCredential {
	out := make([]models.GitCredential, 0, len(items))
	for _, item := range items {
		item.GitCredential.TokenEncrypted = item.TokenEncrypted
		out = append(out, item.GitCredential)
	}
	return out
}

func backupLLMConfigs(items []models.LLMConfig) []databaseBackupLLMConfig {
	out := make([]databaseBackupLLMConfig, 0, len(items))
	for _, item := range items {
		out = append(out, databaseBackupLLMConfig{LLMConfig: item, APIKeyEncrypted: item.APIKeyEncrypted, EmbeddingAPIKeyEnc: item.EmbeddingAPIKeyEnc})
	}
	return out
}

func restoreBackupLLMConfigs(items []databaseBackupLLMConfig) []models.LLMConfig {
	out := make([]models.LLMConfig, 0, len(items))
	for _, item := range items {
		item.LLMConfig.APIKeyEncrypted = item.APIKeyEncrypted
		item.LLMConfig.EmbeddingAPIKeyEnc = item.EmbeddingAPIKeyEnc
		out = append(out, item.LLMConfig)
	}
	return out
}

func backupOAuthLoginStates(items []models.OAuthLoginState) []databaseBackupOAuthLoginState {
	out := make([]databaseBackupOAuthLoginState, 0, len(items))
	for _, item := range items {
		out = append(out, databaseBackupOAuthLoginState{OAuthLoginState: item, State: item.State})
	}
	return out
}

func restoreBackupOAuthLoginStates(items []databaseBackupOAuthLoginState) []models.OAuthLoginState {
	out := make([]models.OAuthLoginState, 0, len(items))
	for _, item := range items {
		item.OAuthLoginState.State = item.State
		out = append(out, item.OAuthLoginState)
	}
	return out
}
