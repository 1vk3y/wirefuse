//go:build windows

package policy

import (
	"errors"
	"syscall"
)

const (
	winErrSharingViolation syscall.Errno = 32
	winErrLockViolation    syscall.Errno = 33
)

// isWindowsSharingConflict reports whether err is a genuine NTFS file-sharing
// or lock violation (ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION), ensuring
// unrelated permission, path, or environment errors are never misclassified as
// OS-level rotation protection.
func isWindowsSharingConflict(err error) bool {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno == winErrSharingViolation || errno == winErrLockViolation
	}
	return false
}
