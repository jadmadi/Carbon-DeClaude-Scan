//go:build !unix

package scanner

import (
	"errors"
	"io/fs"
	"os"
)

var errNotRegularFile = errors.New("not a regular file")

type fileID struct {
	dev uint64
	ino uint64
}

func fileIdentity(_ fs.FileInfo) (fileID, bool) {
	return fileID{}, false
}

// openRegularNoFollow verifies path is a regular file before and after opening on non-Unix platforms.
func openRegularNoFollow(path string) (*os.File, fs.FileInfo, error) {
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !linfo.Mode().IsRegular() {
		return nil, nil, errNotRegularFile
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	finfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		_ = f.Close()
		return nil, nil, errNotRegularFile
	}
	return f, finfo, nil
}

func openRegularFollow(path string) (*os.File, fs.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	finfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !finfo.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, errNotRegularFile
	}
	return f, finfo, nil
}
