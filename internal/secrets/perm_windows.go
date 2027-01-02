//go:build windows

package secrets

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

const (
	seFileObject              = 1
	ownerSecurityInformation  = 0x00000001
	daclSecurityInformation   = 0x00000004
	protectedDACLSecurityInfo = 0x80000000
	aclSizeInformationClass   = 2
	sddlRevision1             = 1
)

var (
	advapi32DLL                   = syscall.NewLazyDLL("advapi32.dll")
	procGetNamedSecurityInfoW     = advapi32DLL.NewProc("GetNamedSecurityInfoW")
	procSetNamedSecurityInfoW     = advapi32DLL.NewProc("SetNamedSecurityInfoW")
	procGetSecurityDescriptorDacl = advapi32DLL.NewProc("GetSecurityDescriptorDacl")
	procGetAclInformation         = advapi32DLL.NewProc("GetAclInformation")
	procGetAce                    = advapi32DLL.NewProc("GetAce")
	procConvertStringSDToSDW      = advapi32DLL.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
)

type winACLSizeInfo struct {
	AceCount      uint32
	AclBytesInUse uint32
	AclBytesFree  uint32
}

type winACEHeader struct {
	AceType  byte
	AceFlags byte
	AceSize  uint16
}

type winAccessACE struct {
	Header   winACEHeader
	Mask     uint32
	SidStart uint32
}

func currentWindowsUserSID() (string, error) {
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return "", fmt.Errorf("open process token: %w", err)
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("get token user: %w", err)
	}
	if tu == nil || tu.User.Sid == nil {
		return "", fmt.Errorf("empty process token user SID")
	}
	return tu.User.Sid.String()
}

func checkSecretFilePermissions(name, path string, info os.FileInfo) error {
	if info.IsDir() {
		return fmt.Errorf("secrets: file %q for %q is a directory", path, name)
	}
	procSID, err := currentWindowsUserSID()
	if err != nil {
		return fmt.Errorf("secrets: resolve Windows process user SID for %q: %w", name, err)
	}

	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("secrets: invalid Windows path %q for %q: %w", path, name, err)
	}

	var (
		ownerSIDPtr *syscall.SID
		daclPtr     uintptr
		sdPtr       uintptr
	)
	r1, _, _ := procGetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		seFileObject,
		ownerSecurityInformation|daclSecurityInformation,
		uintptr(unsafe.Pointer(&ownerSIDPtr)),
		0,
		uintptr(unsafe.Pointer(&daclPtr)),
		0,
		uintptr(unsafe.Pointer(&sdPtr)),
	)
	if r1 != 0 {
		return fmt.Errorf("secrets: GetNamedSecurityInfoW(%q) for %q failed: %w", path, name, syscall.Errno(r1))
	}
	if sdPtr != 0 {
		defer syscall.LocalFree(syscall.Handle(sdPtr))
	}

	ownerSID := ""
	if ownerSIDPtr != nil {
		s, serr := ownerSIDPtr.String()
		if serr != nil {
			return fmt.Errorf("secrets: convert owner SID for %q: %w", path, serr)
		}
		ownerSID = s
	}

	var daclPresent int32
	var daclDefaulted int32
	var sdDacl uintptr
	ok, _, gerr := procGetSecurityDescriptorDacl.Call(
		sdPtr,
		uintptr(unsafe.Pointer(&daclPresent)),
		uintptr(unsafe.Pointer(&sdDacl)),
		uintptr(unsafe.Pointer(&daclDefaulted)),
	)
	if ok == 0 {
		return fmt.Errorf("secrets: GetSecurityDescriptorDacl(%q) for %q failed: %w", path, name, gerr)
	}
	if daclPresent == 0 || sdDacl == 0 {
		return evaluateWindowsDACL(name, path, ownerSID, procSID, false, nil)
	}

	var sizeInfo winACLSizeInfo
	ok, _, aerr := procGetAclInformation.Call(
		sdDacl,
		uintptr(unsafe.Pointer(&sizeInfo)),
		uintptr(unsafe.Sizeof(sizeInfo)),
		aclSizeInformationClass,
	)
	if ok == 0 {
		return fmt.Errorf("secrets: GetAclInformation(%q) for %q failed: %w", path, name, aerr)
	}

	aces := make([]windowsACE, 0, sizeInfo.AceCount)
	for i := uint32(0); i < sizeInfo.AceCount; i++ {
		var acePtr unsafe.Pointer
		ok, _, eerr := procGetAce.Call(sdDacl, uintptr(i), uintptr(unsafe.Pointer(&acePtr)))
		if ok == 0 || acePtr == nil {
			return fmt.Errorf("secrets: GetAce(%q, %d) for %q failed: %w", path, i, name, eerr)
		}
		hdr := (*winACEHeader)(acePtr)
		entry := windowsACE{
			AceType:  hdr.AceType,
			AceFlags: hdr.AceFlags,
		}
		switch hdr.AceType {
		case winAceTypeAccessAllowed, winAceTypeAccessDenied:
			// Verify fixed header, AccessMask, 8-byte SID header, and full
			// variable-length SID (8 + 4*SubAuthorityCount, max 15 sub-authorities)
			// all fit within hdr.AceSize before dereferencing (V040-P3-02).
			const sidMinBytes = 8
			const sidMaxSubAuthorities = 15
			sidOffset := int(unsafe.Offsetof(winAccessACE{}.SidStart))
			if int(hdr.AceSize) < sidOffset+sidMinBytes {
				return fmt.Errorf("secrets: malformed Windows ACE %d (size=%d) on %q", i, hdr.AceSize, path)
			}
			subAuthCount := int(*(*byte)(unsafe.Add(acePtr, sidOffset+1)))
			if subAuthCount > sidMaxSubAuthorities || int(hdr.AceSize) < sidOffset+sidMinBytes+4*subAuthCount {
				return fmt.Errorf("secrets: truncated Windows ACE %d SID (size=%d, subAuthorities=%d) on %q", i, hdr.AceSize, subAuthCount, path)
			}
			ace := (*winAccessACE)(acePtr)
			entry.Mask = ace.Mask
			sidPtr := (*syscall.SID)(unsafe.Pointer(&ace.SidStart))
			sidStr, serr := sidPtr.String()
			if serr != nil {
				return fmt.Errorf("secrets: convert ACE %d SID on %q: %w", i, path, serr)
			}
			entry.SID = sidStr
		default:
			if int(hdr.AceSize) >= int(unsafe.Offsetof(winAccessACE{}.SidStart)) {
				ace := (*winAccessACE)(acePtr)
				entry.Mask = ace.Mask
			} else {
				entry.Mask = 1 // fail-closed non-zero mask on unrecognized ACE
			}
		}
		aces = append(aces, entry)
	}

	return evaluateWindowsDACL(name, path, ownerSID, procSID, true, aces)
}

// RestrictPrivateFilePermissions applies a protected Windows NTFS DACL to path
// granting Full Access exclusively to the current process user,
// NT AUTHORITY\SYSTEM, and BUILTIN\Administrators (disabling inheritance).
func RestrictPrivateFilePermissions(path string) error {
	procSID, err := currentWindowsUserSID()
	if err != nil {
		return fmt.Errorf("secrets: resolve Windows process user SID: %w", err)
	}
	sddl := fmt.Sprintf("D:P(A;;FA;;;%s)(A;;FA;;;SY)(A;;FA;;;BA)", procSID)
	return applyWindowsSDDL(path, sddl)
}

func applyWindowsSDDL(path, sddl string) error {
	sddlPtr, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return fmt.Errorf("secrets: invalid SDDL: %w", err)
	}
	var sdPtr uintptr
	ok, _, cerr := procConvertStringSDToSDW.Call(
		uintptr(unsafe.Pointer(sddlPtr)),
		sddlRevision1,
		uintptr(unsafe.Pointer(&sdPtr)),
		0,
	)
	if ok == 0 || sdPtr == 0 {
		return fmt.Errorf("secrets: ConvertStringSecurityDescriptorToSecurityDescriptorW failed: %w", cerr)
	}
	defer syscall.LocalFree(syscall.Handle(sdPtr))

	var daclPresent int32
	var daclDefaulted int32
	var daclPtr uintptr
	ok, _, derr := procGetSecurityDescriptorDacl.Call(
		sdPtr,
		uintptr(unsafe.Pointer(&daclPresent)),
		uintptr(unsafe.Pointer(&daclPtr)),
		uintptr(unsafe.Pointer(&daclDefaulted)),
	)
	if ok == 0 || daclPresent == 0 || daclPtr == 0 {
		return fmt.Errorf("secrets: extract DACL from SDDL failed: %w", derr)
	}

	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("secrets: invalid Windows path %q: %w", path, err)
	}
	r1, _, _ := procSetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		seFileObject,
		daclSecurityInformation|protectedDACLSecurityInfo,
		0,
		0,
		daclPtr,
		0,
	)
	if r1 != 0 {
		return fmt.Errorf("secrets: SetNamedSecurityInfoW(%q) failed: %w", path, syscall.Errno(r1))
	}
	return nil
}
