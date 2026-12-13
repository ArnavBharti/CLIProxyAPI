// Package localpolicy defines the restrictions for the single-user desktop build.
package localpolicy

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"os"
	"strings"
	"time"
)

// Linked at build time. The desktop build never accepts runtime overrides of these pins.
var Desktop, PanelSHA256, PluginSHA256 string

func Enabled() bool { return Desktop == "yes" }
func Matches(data []byte, pin string) bool {
	sum := sha256.Sum256(data)
	return len(pin) == 64 && subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(pin)) == 1
}
func HubKey(key string) bool {
	return len(key) >= 32 && Matches([]byte(key), os.Getenv("CPA_HUB_SHA256"))
}
func HubRead(method, path string) bool {
	switch method + " " + path {
	case "GET /v0/management/auth-files", "GET /v0/management/auth-files/models", "POST /v0/management/api-call":
		return true
	}
	return false
}
func ConsoleAllowed(method, path string) bool {
	if strings.HasPrefix(path, "/v0/management") {
		return HubRead(method, path)
	}
	if strings.HasPrefix(path, "/v0/resource/") {
		return false
	}
	if !strings.HasPrefix(path, "/v8/management") {
		return true
	}
	if method == http.MethodPost {
		return path == "/v8/management/requests/api-call"
	}
	if method != http.MethodGet {
		return false
	}
	switch path {
	case "/v8/management/credentials/download", "/v8/management/oauth/auth-url", "/v8/management/plugins/store":
		return false
	}
	return !strings.HasPrefix(path, "/v8/management/observability/logs/") && !strings.HasPrefix(path, "/v8/management/plugins/")
}
func QuotaTarget(provider, method, target string) bool {
	if method != "GET" {
		return false
	}
	switch provider {
	case "claude":
		return target == "https://api.anthropic.com/api/oauth/usage" || target == "https://api.anthropic.com/api/oauth/profile"
	case "codex":
		return target == "https://chatgpt.com/backend-api/wham/usage" || target == "https://chatgpt.com/backend-api/wham/rate-limit-reset-credits" || target == "https://chatgpt.com/backend-api/subscriptions" || target == "https://chatgpt.com/backend-api/settings/account_user_setting"
	}
	return false
}

func ConsoleKey(key string) bool {
	path := os.Getenv("CPA_CONSOLE_DIGEST_FILE")
	if len(key) != 20 || path == "" {
		return false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() != 64 {
		return false
	}
	age := time.Since(info.ModTime())
	if age < 0 || age >= 2*time.Hour {
		return false
	}
	digest, err := os.ReadFile(path)
	return err == nil && Matches([]byte(key), string(digest))
}
