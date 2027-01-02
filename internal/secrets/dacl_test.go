package secrets

import (
	"strings"
	"testing"
)

func TestV040EvaluateWindowsDACLPolicy(t *testing.T) {
	const (
		me         = "S-1-5-21-1000-2000-3000-1001"
		otherUser  = "S-1-5-21-1000-2000-3000-1002"
		everyone   = "S-1-1-0"
		usersGroup = "S-1-5-32-545"
		authUsers  = "S-1-5-11"
		anonLogon  = "S-1-5-7"
	)

	// 1. Valid owner-only + SYSTEM + Administrators DACL passes (including with owner == Administrators).
	validACEs := []windowsACE{
		{AceType: winAceTypeAccessAllowed, Mask: 0x001f01ff, SID: me},
		{AceType: winAceTypeAccessAllowed, Mask: 0x001f01ff, SID: winSIDSystem},
		{AceType: winAceTypeAccessAllowed, Mask: 0x001f01ff, SID: winSIDAdministrators},
		{AceType: winAceTypeAccessDenied, Mask: 0x001f01ff, SID: everyone},                                   // explicit deny is safe
		{AceType: winAceTypeAccessAllowed, AceFlags: winAceFlagInheritOnly, Mask: 0x00120089, SID: everyone}, // inherit-only does not apply to file
	}
	for _, owner := range []string{me, winSIDSystem, winSIDAdministrators} {
		if err := evaluateWindowsDACL("BANK_KEY", `C:\secrets\bank.key`, owner, me, true, validACEs); err != nil {
			t.Fatalf("expected valid DACL for owner=%s to pass, got %v", owner, err)
		}
	}

	// 2. NULL DACL (grants full access to Everyone) MUST fail closed!
	if err := evaluateWindowsDACL("BANK_KEY", `C:\secrets\bank.key`, me, me, false, nil); err == nil || !strings.Contains(err.Error(), "NULL Windows DACL") {
		t.Fatalf("expected NULL DACL rejection, got %v", err)
	}

	// 3. Untrusted file owner MUST fail closed!
	if err := evaluateWindowsDACL("BANK_KEY", `C:\secrets\bank.key`, otherUser, me, true, validACEs); err == nil || !strings.Contains(err.Error(), "untrusted Windows SID") {
		t.Fatalf("expected untrusted owner rejection, got %v", err)
	}

	// 4. Broad/untrusted ALLOW ACEs (Everyone, BUILTIN\Users, Authenticated Users, Anonymous, other user) MUST fail closed!
	for _, badSID := range []string{everyone, usersGroup, authUsers, anonLogon, otherUser} {
		aces := append(append([]windowsACE(nil), validACEs...), windowsACE{
			AceType: winAceTypeAccessAllowed,
			Mask:    0x00120089, // FILE_GENERIC_READ
			SID:     badSID,
		})
		if err := evaluateWindowsDACL("BANK_KEY", `C:\secrets\bank.key`, me, me, true, aces); err == nil || !strings.Contains(err.Error(), badSID) {
			t.Fatalf("expected rejection for untrusted ALLOW ACE %s, got %v", badSID, err)
		}
	}

	// 5. Unsupported callback/object ALLOW ACE MUST fail closed!
	cbACEs := append(append([]windowsACE(nil), validACEs...), windowsACE{
		AceType: winAceTypeAccessAllowedCb,
		Mask:    0x00120089,
		SID:     me,
	})
	if err := evaluateWindowsDACL("BANK_KEY", `C:\secrets\bank.key`, me, me, true, cbACEs); err == nil {
		t.Fatal("expected unsupported callback allow ACE to fail closed")
	}
}

func TestV040R2P107RedactorWithExtraMergesImmutably(t *testing.T) {
	base := NewRedactor([]string{"base-secret-token-1111"})

	// Fast path: extra already covered by base returns the exact same pointer.
	if got := base.WithExtra([]string{"base-secret-token-1111"}); got != base {
		t.Fatal("expected WithExtra fast path to reuse base Redactor when no new secrets are added")
	}

	// Merging a new dynamic signing token scrubs BOTH base and dynamic tokens without mutating base.
	merged := base.WithExtra([]string{"dynamic-ephemeral-token-9999"})
	if merged == base {
		t.Fatal("expected distinct Redactor instance when adding dynamic secret")
	}
	out, changed := merged.RedactBytes([]byte(`{"a":"base-secret-token-1111","b":"dynamic-ephemeral-token-9999"}`))
	if !changed || strings.Contains(string(out), "base-secret-token-1111") || strings.Contains(string(out), "dynamic-ephemeral-token-9999") {
		t.Fatalf("merged Redactor did not scrub both secrets: %s", out)
	}

	// Base redactor remains completely unmutated for subsequent requests!
	baseOut, _ := base.RedactBytes([]byte(`{"a":"base-secret-token-1111","b":"dynamic-ephemeral-token-9999"}`))
	if strings.Contains(string(baseOut), "base-secret-token-1111") {
		t.Fatalf("base Redactor lost base token: %s", baseOut)
	}
	if !strings.Contains(string(baseOut), "dynamic-ephemeral-token-9999") {
		t.Fatalf("WithExtra mutated shared base Redactor: %s", baseOut)
	}
}
