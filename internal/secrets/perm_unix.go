//go:build !windows

package secrets

import (
	"fmt"
	"os"
)

func checkSecretFilePermissions(name, path string, info os.FileInfo) error {
	if info.IsDir() {
		return fmt.Errorf("secrets: file %q for %q is a directory", path, name)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("secrets: file %q for %q has unsafe permissions %#o (must be 0600)", path, name, info.Mode().Perm())
	}
	return nil
}

// RestrictPrivateFilePermissions enforces strict owner-only permissions on
// path (mode 0600 on Unix; protected owner/SYSTEM/Administrators NTFS DACL on
// Windows).
func RestrictPrivateFilePermissions(path string) error {
	return os.Chmod(path, 0o600)
}
