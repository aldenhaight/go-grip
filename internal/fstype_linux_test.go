//go:build linux

package internal

import (
	"os"
	"testing"
)

// Runs only under WSL 2, where /mnt/c is a 9p mount of the Windows drive.
func TestWSLWindowsDriveIsPolled(t *testing.T) {
	t.Parallel()

	if _, err := os.Stat("/proc/sys/fs/binfmt_misc/WSLInterop"); err != nil {
		t.Skip("not running under WSL")
	}
	if _, err := os.Stat("/mnt/c"); err != nil {
		t.Skip("no /mnt/c mount")
	}
	if !lacksChangeNotifications("/mnt/c") {
		t.Fatal("expected /mnt/c to be detected as lacking change notifications")
	}
}

// On 32-bit Linux Statfs_t.Type is int32, so magics with the high bit set
// (CIFS, SMB2) arrive negative.
func TestUnnotifiedTypeAcrossFieldWidths(t *testing.T) {
	t.Parallel()

	cifs := uint32(0xff534d42)
	if !isUnnotifiedType(int32(cifs)) { //nolint:gosec // reproducing the 32-bit field
		t.Error("CIFS magic as a negative int32 was not matched")
	}
	if !isUnnotifiedType(int64(cifs)) {
		t.Error("CIFS magic as an int64 was not matched")
	}
	if !isUnnotifiedType(cifs) {
		t.Error("CIFS magic as a uint32 was not matched")
	}
	if !isUnnotifiedType(int64(0x01021997)) {
		t.Error("9p magic was not matched")
	}
	if isUnnotifiedType(int64(0xef53)) {
		t.Error("ext4 was matched")
	}
}
