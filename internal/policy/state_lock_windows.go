//go:build windows

package policy

import (
	"errors"
	"fmt"
	"os"
)

type fileLock struct {
	path string
	file *os.File
}

func acquireStateLock(lockPath string) (*fileLock, error) {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("%w: %s", ErrStateLocked, lockPath)
		}
		return nil, fmt.Errorf("policy: acquire state lock %s: %w", lockPath, err)
	}
	return &fileLock{path: lockPath, file: f}, nil
}

func (l *fileLock) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	_ = os.Remove(l.path)
	return err
}

func syncDirectory(_ string) error {
	// Windows does not support fsync on directory handles via os.Open.
	return nil
}
