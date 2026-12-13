//go:build darwin || linux || freebsd

package pluginhost

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func checkDesktopOwner(path string) error {
	for _, p := range []string{path, filepath.Dir(path)} {
		info, err := os.Lstat(p)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return errors.New("untrusted native library ownership or permissions")
		}
	}
	return nil
}
