//go:build !windows

package snapshot

import (
	"io/fs"
	"syscall"
)

func hardLinkCount(info fs.FileInfo) uint64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		return uint64(st.Nlink)
	}
	return 1
}
