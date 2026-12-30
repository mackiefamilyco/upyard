package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitRollbackAfterPartialDirectoryCreation(t *testing.T) {
	tooLong := strings.Repeat("x", 256)
	for _, tc := range []string{"config", "data"} {
		t.Run(tc, func(t *testing.T) {
			root := t.TempDir()
			existing := filepath.Join(root, "existing")
			if err := os.Mkdir(existing, 0o700); err != nil {
				t.Fatal(err)
			}
			kept := filepath.Join(existing, "keep.txt")
			if err := os.WriteFile(kept, []byte("keep"), 0o600); err != nil {
				t.Fatal(err)
			}
			fresh := filepath.Join(existing, "fresh")
			bad := filepath.Join(fresh, tooLong)
			cfgPath := filepath.Join(root, "config", "config.json")
			dataDir := bad
			if tc == "config" {
				cfgPath = filepath.Join(bad, "config.json")
				dataDir = filepath.Join(root, "data")
			}
			if err := setup(cfgPath, dataDir, io.Reader(bytes.NewReader(nil)), io.Discard); err == nil {
				t.Fatal("expected directory creation to fail")
			}
			for _, d := range []string{fresh, filepath.Join(root, "config"), filepath.Join(root, "data")} {
				if _, err := os.Lstat(d); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s left behind: %v", d, err)
				}
			}
			if b, err := os.ReadFile(kept); err != nil || string(b) != "keep" {
				t.Errorf("existing content changed: %q %v", b, err)
			}
		})
	}
}
