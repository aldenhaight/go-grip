//go:build linux

package internal

import "golang.org/x/sys/unix"

// Filesystem magic numbers (statfs f_type) of filesystems whose files can
// change without the kernel seeing it, so inotify reports nothing: WSL's
// mounts of Windows drives (9p), and network filesystems.
var unnotifiedFilesystems = map[uint32]bool{
	0x01021997: true, // V9FS_MAGIC: WSL 2 drvfs (/mnt/c), other 9p mounts
	0x6969:     true, // NFS_SUPER_MAGIC
	0xff534d42: true, // CIFS_SUPER_MAGIC
	0xfe534d42: true, // SMB2_SUPER_MAGIC
	0x517b:     true, // SMB_SUPER_MAGIC
}

// lacksChangeNotifications reports whether dir is on a filesystem that does
// not deliver change notifications. If statfs fails, it reports false, and
// the notification watcher reports the problem when the folder is added.
func lacksChangeNotifications(dir string) bool {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return false
	}
	return isUnnotifiedType(st.Type)
}

// isUnnotifiedType matches a statfs f_type. Statfs_t.Type is int64, int32
// or uint32 depending on the architecture, and the kernel's value is a
// 32-bit magic number, so compare its low 32 bits: on 32-bit builds the
// CIFS and SMB2 magics arrive negative, and widening them would not match.
func isUnnotifiedType[T int32 | int64 | uint32](typ T) bool {
	return unnotifiedFilesystems[uint32(typ)] //nolint:gosec // truncation to the 32-bit magic is intended
}
