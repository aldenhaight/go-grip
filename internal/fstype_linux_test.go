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
