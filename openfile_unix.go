//go:build unix

package domainparser

import (
	"fmt"
	"os"
	"syscall"
)

func readLocalFileBounded(path string, maxBytes int64) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, &LoadError{
			Category: ErrUnableToLoadResource,
			Cause:    ErrInvalidURI,
			Source:   path,
			Message:  fmt.Sprintf("%q: failed to open resource: %v", path, err),
			Err:      err,
		}
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, &LoadError{
			Category: ErrUnableToLoadResource,
			Cause:    ErrInvalidURI,
			Source:   path,
			Message:  fmt.Sprintf("%q: failed to stat resource: %v", path, err),
			Err:      err,
		}
	}
	if !info.Mode().IsRegular() {
		return nil, &LoadError{
			Category: ErrUnableToLoadResource,
			Cause:    ErrInvalidURI,
			Source:   path,
			Message:  fmt.Sprintf("%q: path is not a regular file", path),
		}
	}
	if info.Size() > maxBytes {
		return nil, &LoadError{
			Category: ErrUnableToLoadResource,
			Cause:    ErrListTooLarge,
			Source:   path,
			Message:  fmt.Sprintf("%q: file size %d exceeds maximum size of %d bytes", path, info.Size(), maxBytes),
		}
	}
	return readBounded(f, maxBytes, path)
}
