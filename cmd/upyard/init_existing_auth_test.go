package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func initDiskSnapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	snap := map[string]string{}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		content := ""
		if info.Mode()&os.ModeSymlink != 0 {
			content, err = os.Readlink(path)
		} else if info.Mode().IsRegular() {
			var b []byte
			b, err = os.ReadFile(path)
			content = string(b)
		}
		if err != nil {
			return err
		}
		snap[rel] = fmt.Sprintf("%v|%d|%s", info.Mode(), info.ModTime().UnixNano(), content)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func TestInitSeparateDataDirRefusesConfigDirAuthStore(t *testing.T) {
	fastInitHash(t)
	for _, kind := range []string{"file", "dangling symlink"} {
		for _, existingData := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/existing data %v", kind, existingData), func(t *testing.T) {
				root := secureDir(t)
				dir := filepath.Join(root, "config")
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				existing := filepath.Join(dir, "auth.json")
				var err error
				if kind == "file" {
					err = os.WriteFile(existing, []byte("existing auth store"), 0o600)
				} else {
					err = os.Symlink(filepath.Join(root, "missing"), existing)
				}
				if err != nil {
					t.Fatal(err)
				}
				data := filepath.Join(root, "data")
				if existingData {
					if err := os.Mkdir(data, 0o700); err != nil {
						t.Fatal(err)
					}
				} else {
					data = filepath.Join(data, "nested")
				}
				before := initDiskSnapshot(t, root)
				var out, stderr bytes.Buffer
				input := strings.NewReader(wizardAnswersOneHTTPSInstance)
				code := runInit([]string{"-config", filepath.Join(dir, "config.json"), "-data-dir", data}, input, &out, &stderr)
				if code != 1 {
					t.Fatalf("exit code = %d, want 1; stderr: %s", code, stderr.String())
				}
				if !strings.Contains(stderr.String(), "existing auth store "+existing) || !strings.Contains(stderr.String(), "nothing was changed") {
					t.Errorf("unclear refusal: %s", stderr.String())
				}
				if input.Len() != len(wizardAnswersOneHTTPSInstance) {
					t.Error("wizard read answers despite refusing to run")
				}
				if after := initDiskSnapshot(t, root); !reflect.DeepEqual(before, after) {
					t.Errorf("disk changed despite refusal:\nbefore: %v\nafter:  %v", before, after)
				}
			})
		}
	}
}

func TestInitSameDirectoryAuthStoreBehaviorUnchanged(t *testing.T) {
	fastInitHash(t)
	for _, explicit := range []bool{false, true} {
		t.Run(fmt.Sprintf("explicit data dir %v", explicit), func(t *testing.T) {
			dir := secureDir(t)
			path := filepath.Join(dir, "config.json")
			data := ""
			if explicit {
				data = dir
			}
			var out bytes.Buffer
			if err := setup(path, data, strings.NewReader(wizardAnswersOneHTTPSInstance), &out); err != nil {
				t.Fatalf("new setup: %v", err)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(dir, "store.key")); err != nil {
				t.Fatal(err)
			}
			before := initDiskSnapshot(t, dir)
			err := setup(path, data, strings.NewReader(wizardAnswersOneHTTPSInstance), &out)
			want := fmt.Sprintf("refusing to overwrite existing file %s (delete it first only if you have a private backup)", filepath.Join(dir, "auth.json"))
			if err == nil || err.Error() != want {
				t.Fatalf("error = %v, want %q", err, want)
			}
			if after := initDiskSnapshot(t, dir); !reflect.DeepEqual(before, after) {
				t.Error("disk changed despite refusal")
			}
		})
	}
}
