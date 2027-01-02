//go:build !windows

package policy

func isWindowsSharingConflict(_ error) bool {
	return false
}
