//go:build windows

package secrets

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV040WindowsNativeDACLEnforcementAndRestriction(t *testing.T) {
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "bank.key")
	if err := os.WriteFile(secretPath, []byte("sk_win_dacl_test_999\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// 1. Grant Everyone (WD = S-1-1-0) generic read via native SDDL -> MUST fail closed!
	procSID, err := currentWindowsUserSID()
	if err != nil {
		t.Fatalf("currentWindowsUserSID: %v", err)
	}
	broadSDDL := "D:P(A;;FA;;;" + procSID + ")(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)"
	if err := applyWindowsSDDL(secretPath, broadSDDL); err != nil {
		t.Fatalf("applyWindowsSDDL broad: %v", err)
	}
	if err := CheckPrivateFilePermissions("WIN_KEY", secretPath); err == nil || !strings.Contains(err.Error(), "S-1-1-0") {
		t.Fatalf("expected Windows DACL rejection for Everyone (S-1-1-0), got %v", err)
	}
	if _, err := Load(map[string]Spec{"WIN_KEY": {FromFile: secretPath}}); err == nil {
		t.Fatal("secrets.Load accepted file readable by Everyone on Windows")
	}

	// 2. Apply RestrictPrivateFilePermissions -> MUST pass native DACL check & Load!
	if err := RestrictPrivateFilePermissions(secretPath); err != nil {
		t.Fatalf("RestrictPrivateFilePermissions: %v", err)
	}
	if err := CheckPrivateFilePermissions("WIN_KEY", secretPath); err != nil {
		t.Fatalf("expected restricted Windows DACL to pass, got %v", err)
	}
	st, err := Load(map[string]Spec{"WIN_KEY": {FromFile: secretPath}})
	if err != nil {
		t.Fatalf("secrets.Load after restriction failed: %v", err)
	}
	if val, ok := st.Resolve("WIN_KEY"); !ok || val != "sk_win_dacl_test_999" {
		t.Fatalf("Resolve(WIN_KEY) = (%q, %v)", val, ok)
	}
}
