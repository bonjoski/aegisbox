package ipc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/kit/logging"
)

func TestTokenStoreRedaction(t *testing.T) {
	store := NewTokenStore(time.Hour)
	wantHidden, err := store.IssueToken(1234, "1.0.0", "darwin")
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	if !store.ValidateToken(wantHidden) {
		t.Fatal("ValidateToken returned false for newly issued token")
	}

	if got := fmt.Sprintf("%s", any(store.adminSecret)); got != "[REDACTED]" {
		t.Fatalf("adminSecret %%s = %q, want [REDACTED]", got)
	}
	rawJSON, err := json.Marshal(store.adminSecret)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if string(rawJSON) != `"[REDACTED]"` {
		t.Fatalf("json.Marshal = %s, want \"[REDACTED]\"", string(rawJSON))
	}

	for _, format := range []string{"json", "text"} {
		var buf bytes.Buffer
		logger := logging.NewLogger(logging.Config{
			Format: format,
			Level:  slog.LevelDebug,
			Writer: &buf,
		})
		logger.Info("ipc store state",
			"store", store,
			"session", SessionInfo{Token: wantHidden, ClientPID: 1234},
		)
		out := buf.String()
		if strings.Contains(out, wantHidden) || strings.Contains(out, store.adminSecret.Reveal()) {
			t.Fatalf("format=%s leaked IPC token/adminSecret: %s", format, out)
		}
		if !strings.Contains(out, "[REDACTED]") {
			t.Fatalf("format=%s missing [REDACTED]: %s", format, out)
		}
	}
}

func TestTokenStoreLogValueNilSafe(t *testing.T) {
	var nilStore *TokenStore
	if got := nilStore.LogValue(); got.String() != "<nil>" {
		t.Fatalf("nil TokenStore.LogValue() = %q, want <nil>", got.String())
	}
}

func TestSessionInfoStringRedaction(t *testing.T) {
	wantHidden := "ipc-" + "session-" + "secret-xyz"
	si := SessionInfo{
		Token:          wantHidden,
		ClientPID:      4242,
		ClientVersion:  "1.0.0",
		ClientPlatform: "darwin",
	}
	for _, formatted := range []string{
		fmt.Sprintf("%s", any(si)),
		fmt.Sprintf("%v", si),
		fmt.Sprintf("%#v", si),
		fmt.Sprintf("%+v", si),
	} {
		if strings.Contains(formatted, wantHidden) {
			t.Fatalf("SessionInfo formatting leaked Token: %s", formatted)
		}
		if !strings.Contains(formatted, "[REDACTED]") {
			t.Fatalf("SessionInfo formatting missing [REDACTED]: %s", formatted)
		}
	}
}
