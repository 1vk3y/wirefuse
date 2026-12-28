//go:build windows

package ca

import (
	"errors"
	"fmt"
	"os"
	"time"
)

func lockInitDir(lockPath string) (func(), error) {
	deadline := time.Now().Add(10 * time.Second)
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if err == nil {
			return func() {
				_ = f.Close()
				_ = os.Remove(lockPath)
			}, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("ca: acquire init lock %s: %w", lockPath, err)
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("ca: timed out waiting for init lock %s", lockPath)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func checkPrivateKeyPermissions(keyPath string, info os.FileInfo) error {
	// Windows maps non-readonly files to 0666; verify it is a regular file and
	// rely on Windows NTFS ACLs for user-scoped key protection.
	if info.IsDir() {
		return fmt.Errorf("ca: private key %s is a directory", keyPath)
	}
	return nil
}
