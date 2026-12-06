// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package tests

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Complement the full-title, 7dtd and port checks in the platform neutrality
// test: even abbreviated adapter names and its persistent path must stay out
// of production platform code.
func TestSevenDaysCoreNeutralityAliases(t *testing.T) {
	t.Parallel()

	forbidden := []string{"sevendays", "seven-days", "/sdtd"}
	root := filepath.Join("..", "internal", "platform")
	err := filepath.WalkDir(root, func(filename string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || filepath.Ext(filename) != ".go" || strings.HasSuffix(filename, "_test.go") {
			return nil
		}
		contents, err := os.ReadFile(filename)
		if err != nil {
			return err
		}
		source := strings.ToLower(string(contents))
		for _, token := range forbidden {
			if strings.Contains(source, token) {
				t.Errorf("production core file %s contains adapter-specific token %q", filename, token)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scan production core: %v", err)
	}
}
