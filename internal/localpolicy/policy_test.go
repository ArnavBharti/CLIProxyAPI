package localpolicy

import "testing"

func TestDesktopPrivileges(t *testing.T) {
	if !HubRead("GET", "/v0/management/auth-files") || HubRead("GET", "/v8/management/config") || ConsoleAllowed("GET", "/v8/management/credentials/download") || ConsoleAllowed("PATCH", "/v8/management/config") || ConsoleAllowed("POST", "/v8/management/plugins/store/example/install") {
		t.Fatal("unexpected management capability")
	}
	const usage = "https://api.anthropic.com/api/oauth/usage"
	if !QuotaTarget("claude", "GET", usage) || QuotaTarget("codex", "GET", usage) || QuotaTarget("claude", "POST", usage) || QuotaTarget("claude", "GET", "https://example.invalid/") {
		t.Fatal("unexpected quota destination")
	}
}
