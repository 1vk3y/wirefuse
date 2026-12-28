//go:build !windows

package policy

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

type fileLock struct {
	file *os.File
}

func acquireStateLock(lockPath string) (*fileLock, error) {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("policy: open state lock %s: %w", lockPath, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, fmt.Errorf("%w: %s", ErrStateLocked, lockPath)
		}
		return nil, fmt.Errorf("policy: lock state file %s: %w", lockPath, err)
	}
	return &fileLock{file: f}, nil
}

func (l *fileLock) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	_ = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	err := l.file.Close()
	l.file = nil
	return err
}

func syncDirectory(dir string) error {
	df, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("policy: open dir for sync: %w", err)
	}
	syncErr := df.Sync()
	closeErr := df.Close()
	if syncErr != nil {
		// Ignore filesystems that explicitly report directory fsync unsupported.
		if !errors.Is(syncErr, syscall.EINVAL) && !errors.Is(syncErr, syscall.ENOTSUP) && !errors.Is(syncErr, syscall.EOPNOTSUPP) {
			return fmt.Errorf("policy: sync state dir: %w", syncErr)
		}
	}
	if closeErr != nil {
		return fmt.Errorf("policy: close state dir: %w", closeErr)
	}
	return nil
}
