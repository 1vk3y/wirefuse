package secrets

import (
	"fmt"
	"strings"
)

const (
	winAceTypeAccessAllowed      byte = 0
	winAceTypeAccessDenied       byte = 1
	winAceTypeAccessAllowedObj   byte = 5
	winAceTypeAccessAllowedCb    byte = 9
	winAceTypeAccessAllowedCbObj byte = 11

	winAceFlagInheritOnly byte = 0x08

	winSIDSystem         = "S-1-5-18"     // NT AUTHORITY\SYSTEM
	winSIDAdministrators = "S-1-5-32-544" // BUILTIN\Administrators
)

type windowsACE struct {
	AceType  byte
	AceFlags byte
	Mask     uint32
	SID      string
}

// evaluateWindowsDACL verifies that a private secret or key file on Windows is
// protected by an explicit, non-null NTFS DACL whose owner and effective
// ACCESS_ALLOWED trustees are strictly limited to the current WireFuse process
// user, NT AUTHORITY\SYSTEM, and BUILTIN\Administrators.
//
// Kept OS-independent so DACL policy invariants are unit-tested on every OS in
// addition to native Win32 enforcement on Windows hosts.
func evaluateWindowsDACL(name, path, ownerSID, processUserSID string, daclPresent bool, aces []windowsACE) error {
	if !daclPresent {
		return fmt.Errorf("secrets: file %q for %q has a NULL Windows DACL (grants unrestricted access to Everyone); run: icacls %q /inheritance:r /grant:r \"%%USERNAME%%:F\"", path, name, path)
	}
	normOwner := strings.ToUpper(strings.TrimSpace(ownerSID))
	normProc := strings.ToUpper(strings.TrimSpace(processUserSID))
	if normProc == "" {
		return fmt.Errorf("secrets: cannot determine current Windows process user SID while validating %q for %q", path, name)
	}

	isTrustedSID := func(sid string) bool {
		s := strings.ToUpper(strings.TrimSpace(sid))
		return s != "" && (s == normProc || s == winSIDSystem || s == winSIDAdministrators)
	}

	if normOwner == "" || !isTrustedSID(normOwner) {
		return fmt.Errorf("secrets: file %q for %q is owned by untrusted Windows SID %q (expected current user %s, SYSTEM, or Administrators)", path, name, ownerSID, normProc)
	}

	for _, ace := range aces {
		// Inherit-only ACEs do not apply to the file object itself.
		if ace.AceFlags&winAceFlagInheritOnly != 0 {
			continue
		}
		switch ace.AceType {
		case winAceTypeAccessAllowed:
			if ace.Mask == 0 {
				continue
			}
			if !isTrustedSID(ace.SID) {
				return fmt.Errorf("secrets: file %q for %q grants Windows ACL access (mask=0x%08x) to untrusted SID %q (must restrict to current user, SYSTEM, and Administrators; e.g. icacls %q /inheritance:r /grant:r \"%%USERNAME%%:F\")",
					path, name, ace.Mask, ace.SID, path)
			}
		case winAceTypeAccessDenied:
			// Explicit DENY ACEs only restrict access and do not weaken privacy.
			continue
		case winAceTypeAccessAllowedObj, winAceTypeAccessAllowedCb, winAceTypeAccessAllowedCbObj:
			if ace.Mask != 0 {
				return fmt.Errorf("secrets: file %q for %q contains unsupported Windows allow ACE type %d (mask=0x%08x); restrict DACL to explicit owner-only ACEs",
					path, name, ace.AceType, ace.Mask)
			}
		default:
			// Unknown ACE type: fail closed if it carries non-zero access mask.
			if ace.Mask != 0 {
				return fmt.Errorf("secrets: file %q for %q contains unrecognized Windows ACE type %d (mask=0x%08x) (fail-closed)",
					path, name, ace.AceType, ace.Mask)
			}
		}
	}
	return nil
}
