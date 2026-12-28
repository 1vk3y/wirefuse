//go:build windows

package secrets

import (
	"fmt"
	"os"
)

func checkSecretFilePermissions(name, path string, info os.FileInfo) error {
	// Windows maps non-readonly files to 0666; verify it is a regular file and
	// rely on Windows NTFS ACLs for secret file protection.
	if info.IsDir() {
		return fmt.Errorf("secrets: file %q for %q is a directory", path, name)
	}
	return nil
}
