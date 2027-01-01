//go:build unix

package updater

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func openSafeCacheFile(path string) (*os.File, error) {
	flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
	fd, err := syscall.Open(path, flags, 0)
	if err != nil {
		return nil, &os.PathError{
			Op:   "open",
			Path: path,
			Err:  err,
		}
	}
	f := os.NewFile(uintptr(fd), path)
	info, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat update cache: %w", statErr)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("update cache is not a regular file")
	}
	if info.Mode().Perm()&0o002 != 0 {
		_ = f.Close()
		return nil, errors.New("refusing world-writable update cache file")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		_ = f.Close()
		return nil, errors.New("missing unix stat metadata on update cache")
	}
	if int(st.Uid) != os.Getuid() {
		_ = f.Close()
		return nil, fmt.Errorf("update cache uid %d does not match current uid %d", st.Uid, os.Getuid())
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
	perm := info.Mode().Perm()
	if perm&0o002 != 0 {
		return fmt.Errorf("refusing world-writable parent directory (mode %04o)", perm)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("missing unix stat metadata on parent directory")
	}
	uid := os.Getuid()
	if st.Uid != 0 && int(st.Uid) != uid {
		return fmt.Errorf("unsafe parent directory owner uid %d (want 0 or %d)", st.Uid, uid)
	}
	if perm&0o020 != 0 && info.Mode()&os.ModeSticky == 0 {
		isUserPrivateGroup := st.Uid != 0 && int(st.Uid) == uid && st.Gid == st.Uid && int(st.Gid) == os.Getgid()
		if !isUserPrivateGroup {
			return fmt.Errorf("refusing shared group-writable parent directory (mode %04o, uid %d, gid %d)", perm, st.Uid, st.Gid)
		}
	}
	return nil
}
