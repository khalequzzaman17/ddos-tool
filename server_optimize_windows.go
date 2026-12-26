//go:build windows

package main

import "errors"

func getFDLimits() (cur uint64, max uint64) {
	return 0, 0
}

func raiseProcessFDLimit(target uint64) (before uint64, after uint64, err error) {
	return 0, 0, errors.New("RLIMIT_NOFILE is not applicable on Windows")
}

func isRootUser() bool {
	return false
}
