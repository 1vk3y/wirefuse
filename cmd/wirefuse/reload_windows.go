//go:build windows

package main

import "os"

// watchReloadSignal returns a nil channel on Windows (which lacks POSIX SIGHUP);
// Windows operators trigger zero-downtime hot-reload via `wirefuse policy reload`
// or `POST /v1/policy/reload`.
func watchReloadSignal() (<-chan os.Signal, func()) {
	return nil, func() {}
}
