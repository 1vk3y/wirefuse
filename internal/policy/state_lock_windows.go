//go:build windows

package policy

import (
	"errors"
	"fmt"
	"syscall"
)

const (
	errSharingViolation syscall.Errno = 32 // Win32 ERROR_SHARING_VIOLATION
	errLockViolation    syscall.Errno = 33 // Win32 ERROR_LOCK_VIOLATION
)

type fileLock struct {
	handle syscall.Handle
}

// acquireStateLock opens lockPath with Windows native zero-share exclusive
// access (shareMode = 0). If the process crashes, the Windows kernel
// automatically closes the handle and releases the lock (no stale lock file).
func acquireStateLock(lockPath string) (*fileLock, error) {
	pathPtr, err := syscall.UTF16PtrFromString(lockPath)
	if err != nil {
		return nil, fmt.Errorf("policy: invalid lock path %s: %w", lockPath, err)
	}
	h, err := syscall.CreateFile(
		pathPtr,
		syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		0, // exclusive: no concurrent reader/writer sharing
		nil,
		syscall.OPEN_ALWAYS,
		syscall.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		if errors.Is(err, errSharingViolation) || errors.Is(err, errLockViolation) {
			return nil, fmt.Errorf("%w: %s", ErrStateLocked, lockPath)
		}
		return nil, fmt.Errorf("policy: acquire state lock %s: %w", lockPath, err)
	}
	return &fileLock{handle: h}, nil
}

func (l *fileLock) Close() error {
	if l == nil || l.handle == 0 || l.handle == syscall.InvalidHandle {
		return nil
	}
	err := syscall.CloseHandle(l.handle)
	l.handle = syscall.InvalidHandle
	return err
}

func syncDirectory(_ string) error {
	// Windows does not support fsync on directory handles via os.Open.
	return nil
}
