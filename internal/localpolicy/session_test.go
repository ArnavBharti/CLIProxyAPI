package localpolicy

import (
	"crypto/sha256"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestConsoleSession(t *testing.T) {
	p := t.TempDir() + "/session"
	t.Setenv("CPA_CONSOLE_DIGEST_FILE", p)
	const code = "0123456789abcdefabcd"
	if err := os.WriteFile(p, []byte(fmt.Sprintf("%x", sha256.Sum256([]byte(code)))), 0600); err != nil {
		t.Fatal(err)
	}
	if !ConsoleKey(code) || ConsoleKey("0123456789abcdefabce") {
		t.Fatal("incorrect session authentication")
	}
	past := time.Now().Add(-3 * time.Hour)
	if err := os.Chtimes(p, past, past); err != nil {
		t.Fatal(err)
	}
	if ConsoleKey(code) {
		t.Fatal("expired session accepted")
	}
}
