//go:build unix

package scanner

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

var errNotRegularFile = errors.New("not a regular file")

type fileID struct {
	dev uint64
	ino uint64
}

func fileIdentity(info fs.FileInfo) (fileID, bool) {
	if info == nil {
		return fileID{}, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return fileID{}, false
	}
	return fileID{
		dev: uint64(st.Dev),
		ino: uint64(st.Ino),
	}, true
}

// openRegularNoFollow opens path without following a leaf symlink or blocking on
// FIFOs/devices, and verifies via fstat that the descriptor refers to a regular file.
func openRegularNoFollow(path string) (*os.File, fs.FileInfo, error) {
	flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
	fd, err := syscall.Open(path, flags, 0)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	info, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return nil, nil, statErr
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, errNotRegularFile
	}
	_ = syscall.SetNonblock(fd, false)
	return f, info, nil
}

// openRegularFollow opens a magic symlink such as /proc/<pid>/exe without blocking
// on FIFOs/devices and verifies via fstat that the target is a regular file.
func openRegularFollow(path string) (*os.File, fs.FileInfo, error) {
	flags := syscall.O_RDONLY | syscall.O_NONBLOCK | syscall.O_CLOEXEC
	fd, err := syscall.Open(path, flags, 0)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	info, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return nil, nil, statErr
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, errNotRegularFile
	}
	_ = syscall.SetNonblock(fd, false)
	return f, info, nil
}
