//go:build !windows

package main

// checkOwner: only Windows seals the key to the service's own account.
func checkOwner(string) error { return nil }
