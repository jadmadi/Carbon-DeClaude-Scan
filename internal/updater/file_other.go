//go:build !unix

package updater

import (
	"errors"
	"fmt"
	"os"
)

func openSafeCacheFile(path string) (*os.File, error) {
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return nil, errors.New("update cache is not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat update cache: %w", statErr)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("update cache is not a regular file")
	}
	return f, nil
}

func verifySafeParentDir(info os.FileInfo) error {
	if info == nil || !info.IsDir() {
		return errors.New("target parent path is not a directory")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("refusing symlinked parent directory")
	}
	return nil
}
