//go:build !windows

package main

import (
	"os"
)

func createTempBlockingFile(dir, pattern string) (*os.File, error) {
	return os.CreateTemp(dir, pattern)
}
