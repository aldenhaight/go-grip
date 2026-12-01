//go:build !linux

package internal

// lacksChangeNotifications reports false outside Linux. Use --watch=poll
// for folders whose changes are not reported, such as network shares.
func lacksChangeNotifications(string) bool { return false }
