//go:build windows

package snapshot

import "io/fs"

func hardLinkCount(_ fs.FileInfo) uint64 {
	return 1
}
