//go:build windows

package ca

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"

	"github.com/1vk3y/wirefuse/internal/secrets"
)

const (
	errSharingViolation syscall.Errno = 32 // Win32 ERROR_SHARING_VIOLATION
	errLockViolation    syscall.Errno = 33 // Win32 ERROR_LOCK_VIOLATION
)

// lockInitDir acquires a Windows native zero-share exclusive file handle lock
// (automatically released by the kernel on process crash).
func lockInitDir(lockPath string) (func(), error) {
	pathPtr, err := syscall.UTF16PtrFromString(lockPath)
	if err != nil {
		return nil, fmt.Errorf("ca: invalid init lock path %s: %w", lockPath, err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		h, err := syscall.CreateFile(
			pathPtr,
			syscall.GENERIC_READ|syscall.GENERIC_WRITE,
			0, // exclusive: no concurrent sharing
			nil,
			syscall.OPEN_ALWAYS,
			syscall.FILE_ATTRIBUTE_NORMAL,
			0,
		)
		if err == nil {
			return func() {
				_ = syscall.CloseHandle(h)
			}, nil
		}
		if !errors.Is(err, errSharingViolation) && !errors.Is(err, errLockViolation) {
			return nil, fmt.Errorf("ca: acquire init lock %s: %w", lockPath, err)
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("ca: timed out waiting for init lock %s", lockPath)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func isReadOnlyLockErr(err error) bool {
	return errors.Is(err, os.ErrPermission)
}

func checkPrivateKeyPermissions(keyPath string, info os.FileInfo) error {
	if info.IsDir() {
		return fmt.Errorf("ca: private key %s is a directory", keyPath)
	}
	if err := secrets.CheckPrivateFilePermissions("ca.key", keyPath); err != nil {
		return fmt.Errorf("ca: private key %s failed Windows DACL check: %w", keyPath, err)
	}
	return nil
}
