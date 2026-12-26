//go:build !windows

package main

import (
	"os"
	"syscall"
)

func getFDLimits() (cur uint64, max uint64) {
	var rlim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rlim); err != nil {
		return 0, 0
	}
	return rlim.Cur, rlim.Max
}

// raiseProcessFDLimit raises the current process soft RLIMIT_NOFILE toward target (capped at hard limit).
func raiseProcessFDLimit(target uint64) (before uint64, after uint64, err error) {
	var rlim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rlim); err != nil {
		return 0, 0, err
	}
	before = rlim.Cur
	desired := target
	if rlim.Max > 0 && desired > rlim.Max {
		desired = rlim.Max
	}
	if desired <= rlim.Cur {
		return before, before, nil
	}
	rlim.Cur = desired
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &rlim); err != nil {
		return before, before, err
	}
	return before, desired, nil
}

func isRootUser() bool {
	return os.Geteuid() == 0
}
