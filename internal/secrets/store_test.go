package secrets

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestLoadFromEnvAndFileFailClosed(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(keyFile, []byte("sk_file_secret_123456\n"), 0o600); err != nil {
		t.Fatalf("write secret file: %v", err)
	}
	t.Setenv("WF_TEST_ENV_SECRET", "sk_env_secret_654321")

	st, err := Load(map[string]Spec{
		"ENV_KEY":  {FromEnv: "WF_TEST_ENV_SECRET"},
		"FILE_KEY": {FromFile: keyFile},
	})
	if err != nil {
		t.Fatalf("Load valid secrets: %v", err)
	}
	if v, ok := st.Resolve("ENV_KEY"); !ok || v != "sk_env_secret_654321" {
		t.Fatalf("unexpected ENV_KEY: %q %v", v, ok)
	}
	if v, ok := st.Resolve("FILE_KEY"); !ok || v != "sk_file_secret_123456" {
		t.Fatalf("unexpected FILE_KEY: %q %v", v, ok)
	}

	// Missing env var -> fail closed.
	if _, err := Load(map[string]Spec{"MISS": {FromEnv: "WF_UNSET_VAR_XYZ"}}); err == nil {
		t.Fatal("expected error for unset env var")
	}
	// Both from_env and from_file set -> fail closed.
	if _, err := Load(map[string]Spec{"BOTH": {FromEnv: "WF_TEST_ENV_SECRET", FromFile: keyFile}}); err == nil {
		t.Fatal("expected error when both from_env and from_file are set")
	}
	// Empty file -> fail closed.
	emptyFile := filepath.Join(dir, "empty.txt")
	_ = os.WriteFile(emptyFile, []byte("   \n"), 0o600)
	if _, err := Load(map[string]Spec{"EMPTY": {FromFile: emptyFile}}); err == nil {
		t.Fatal("expected error for empty secret file")
	}
	// Open permissions on Unix -> fail closed.
	if runtime.GOOS != "windows" {
		_ = os.Chmod(keyFile, 0o644)
		if _, err := Load(map[string]Spec{"OPEN": {FromFile: keyFile}}); err == nil {
			t.Fatal("expected error for world-readable secret file on Unix")
		}
	}
}
