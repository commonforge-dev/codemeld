//go:build !linux

package skills

import (
	"errors"
	"os"
)

var errUnsupported = errors.New("codemeld cannot uninstall skills safely on this operating system; delete the folder yourself")

func openBeneathSyscall(*os.File, string, bool) (*os.File, error) {
	return nil, errUnsupported
}

func pinEntry(*os.File, string) (*os.File, error) {
	return nil, errUnsupported
}
