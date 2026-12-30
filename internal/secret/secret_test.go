package secret

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestSecretRedaction(t *testing.T) {
	const raw = "uk2_super_secret_api_key_987654321"
	s := New(raw)

	if s.Value() != raw {
		t.Fatalf("Value() = %q, want %q", s.Value(), raw)
	}
	if s.IsZero() {
		t.Fatal("IsZero() = true, want false")
	}
	if !(Secret{}).IsZero() {
		t.Fatal("zero Secret IsZero() = false, want true")
	}

	checks := map[string]string{
		"String":    s.String(),
		"GoString":  s.GoString(),
		"fmt_%s":    fmt.Sprintf("%s", s),
		"fmt_%v":    fmt.Sprintf("%v", s),
		"fmt_%+v":   fmt.Sprintf("%+v", s),
		"fmt_%#v":   fmt.Sprintf("%#v", s),
		"fmt_%q":    fmt.Sprintf("%q", s),
		"struct_%v": fmt.Sprintf("%+v", struct{ Key Secret }{Key: s}),
	}
	for name, out := range checks {
		if strings.Contains(out, raw) {
			t.Errorf("%s leaked secret value: %q", name, out)
		}
		if !strings.Contains(out, Redacted) {
			t.Errorf("%s = %q, expected %q", name, out, Redacted)
		}
	}

	jsonBytes, err := json.Marshal(struct {
		Key Secret `json:"key"`
	}{Key: s})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if strings.Contains(string(jsonBytes), raw) {
		t.Fatalf("json.Marshal leaked secret: %s", jsonBytes)
	}
	if string(jsonBytes) != `{"key":"[redacted]"}` {
		t.Fatalf("json.Marshal = %s, want %s", jsonBytes, `{"key":"[redacted]"}`)
	}

	textBytes, err := s.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText: %v", err)
	}
	if string(textBytes) != Redacted {
		t.Fatalf("MarshalText = %q, want %q", textBytes, Redacted)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	logger.Info("loaded key", slog.Any("api_key", s))
	if strings.Contains(logBuf.String(), raw) {
		t.Fatalf("slog output leaked secret: %s", logBuf.String())
	}
	if !strings.Contains(logBuf.String(), Redacted) {
		t.Fatalf("slog output missing %q: %s", Redacted, logBuf.String())
	}
}

func TestLoadFilePermissionsAndContent(t *testing.T) {
	dir := t.TempDir()
	const secretVal = "uk2_my_private_kuma_token_12345"

	t.Run("valid 0600 trims whitespace", func(t *testing.T) {
		p := filepath.Join(dir, "ok600.key")
		if err := os.WriteFile(p, []byte("  "+secretVal+"\n\t "), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := CheckFilePermissions(p); err != nil {
			t.Fatalf("CheckFilePermissions(0600) failed: %v", err)
		}
		got, err := LoadFile(p)
		if err != nil {
			t.Fatalf("LoadFile(0600) failed: %v", err)
		}
		if got.Value() != secretVal {
			t.Fatalf("got %q, want %q", got.Value(), secretVal)
		}
	})

	t.Run("valid 0400", func(t *testing.T) {
		p := filepath.Join(dir, "ok400.key")
		if err := os.WriteFile(p, []byte(secretVal), 0o400); err != nil {
			t.Fatal(err)
		}
		got, err := LoadFile(p)
		if err != nil {
			t.Fatalf("LoadFile(0400) failed: %v", err)
		}
		if got.Value() != secretVal {
			t.Fatalf("got %q, want %q", got.Value(), secretVal)
		}
	})

	insecureModes := []os.FileMode{0o640, 0o604, 0o644, 0o660, 0o620, 0o602, 0o666, 0o750}
	for _, mode := range insecureModes {
		t.Run(fmt.Sprintf("reject_%04o", mode), func(t *testing.T) {
			p := filepath.Join(dir, fmt.Sprintf("bad_%04o.key", mode))
			if err := os.WriteFile(p, []byte(secretVal), 0o600); err != nil {
				t.Fatal(err)
			}
			// Explicitly chmod to bypass umask.
			if err := os.Chmod(p, mode); err != nil {
				t.Fatal(err)
			}

			err := CheckFilePermissions(p)
			if err == nil {
				t.Fatalf("CheckFilePermissions(%04o) succeeded, want error", mode)
			}
			if !strings.Contains(err.Error(), p) {
				t.Errorf("error %q does not name file path %q", err.Error(), p)
			}
			if strings.Contains(err.Error(), secretVal) {
				t.Errorf("error leaked secret value: %q", err.Error())
			}

			_, err = LoadFile(p)
			if err == nil {
				t.Fatalf("LoadFile(%04o) succeeded, want error", mode)
			}
			if !strings.Contains(err.Error(), p) {
				t.Errorf("error %q does not name file path %q", err.Error(), p)
			}
			if strings.Contains(err.Error(), secretVal) {
				t.Errorf("error leaked secret value: %q", err.Error())
			}
		})
	}

	t.Run("reject empty file", func(t *testing.T) {
		p := filepath.Join(dir, "empty.key")
		if err := os.WriteFile(p, []byte("   \n\t  "), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadFile(p)
		if err == nil {
			t.Fatal("LoadFile(empty) succeeded, want error")
		}
		if !strings.Contains(err.Error(), p) {
			t.Errorf("error %q should name file path %q", err.Error(), p)
		}
	})

	t.Run("reject directory", func(t *testing.T) {
		sub := filepath.Join(dir, "adir")
		if err := os.Mkdir(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := CheckFilePermissions(sub); err == nil {
			t.Fatal("CheckFilePermissions(dir) succeeded, want error")
		}
		if _, err := LoadFile(sub); err == nil {
			t.Fatal("LoadFile(dir) succeeded, want error")
		}
	})
}

func TestLoadEnv(t *testing.T) {
	lookup := func(vals map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) {
			v, ok := vals[k]
			return v, ok
		}
	}

	s, err := LoadEnvWithLookup("KUMA_KEY", lookup(map[string]string{"KUMA_KEY": "  uk2_abc123 \n"}))
	if err != nil {
		t.Fatalf("LoadEnvWithLookup failed: %v", err)
	}
	if s.Value() != "uk2_abc123" {
		t.Fatalf("got %q, want %q", s.Value(), "uk2_abc123")
	}

	if _, err := LoadEnvWithLookup("MISSING", lookup(map[string]string{})); err == nil {
		t.Fatal("expected error for missing env var")
	}
	if _, err := LoadEnvWithLookup("EMPTY", lookup(map[string]string{"EMPTY": "   "})); err == nil {
		t.Fatal("expected error for whitespace-only env var")
	}
}

func TestPrivateFileIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path + ".link"); err == nil {
		t.Fatal("accepted symlink")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	info.Sys().(*syscall.Stat_t).Uid++
	if err := checkFileInfo(path, info); err == nil || !strings.Contains(err.Error(), "chown") {
		t.Fatal("wrong owner accepted")
	}
}

func TestReadPublicFile(t *testing.T) {
	dir := t.TempDir()

	t.Run("valid file needs no secret permissions", func(t *testing.T) {
		// Public CA bundles are commonly installed world-readable.
		p := filepath.Join(dir, "public.pem")
		if err := os.WriteFile(p, []byte("-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		data, err := ReadPublicFile(p, MaxPublicFileBytes)
		if err != nil {
			t.Fatalf("ReadPublicFile: %v", err)
		}
		if !strings.Contains(string(data), "fixture") {
			t.Errorf("ReadPublicFile returned %q", data)
		}
	})

	t.Run("accepts file exactly at the limit", func(t *testing.T) {
		p := filepath.Join(dir, "exact.pem")
		if err := os.WriteFile(p, bytes.Repeat([]byte("a"), MaxPublicFileBytes), 0o644); err != nil {
			t.Fatal(err)
		}
		data, err := ReadPublicFile(p, MaxPublicFileBytes)
		if err != nil {
			t.Fatalf("ReadPublicFile at limit: %v", err)
		}
		if int64(len(data)) != MaxPublicFileBytes {
			t.Errorf("ReadPublicFile returned %d bytes, want %d", len(data), MaxPublicFileBytes)
		}
	})

	t.Run("rejects oversized file without truncating", func(t *testing.T) {
		p := filepath.Join(dir, "huge.pem")
		if err := os.WriteFile(p, bytes.Repeat([]byte("a"), MaxPublicFileBytes+1), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := ReadPublicFile(p, MaxPublicFileBytes)
		if err == nil {
			t.Fatal("ReadPublicFile accepted an oversized file")
		}
		if !strings.Contains(err.Error(), p) || !strings.Contains(err.Error(), "limit") {
			t.Errorf("error %q should name the path and the size limit", err)
		}
	})

	t.Run("rejects symlink", func(t *testing.T) {
		target := filepath.Join(dir, "real.pem")
		if err := os.WriteFile(target, []byte("fixture"), 0o644); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link.pem")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		_, err := ReadPublicFile(link, MaxPublicFileBytes)
		if err == nil {
			t.Fatal("ReadPublicFile accepted a symlink")
		}
		if !strings.Contains(err.Error(), "symlink") {
			t.Errorf("error %q does not name the symlink problem", err)
		}
	})

	t.Run("rejects directory", func(t *testing.T) {
		if _, err := ReadPublicFile(dir, MaxPublicFileBytes); err == nil {
			t.Fatal("ReadPublicFile accepted a directory")
		}
	})

	t.Run("rejects fifo without blocking", func(t *testing.T) {
		p := filepath.Join(dir, "ca.fifo")
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Fatal(err)
		}
		// O_NONBLOCK keeps this open from hanging forever on a FIFO with no writer.
		_, err := ReadPublicFile(p, MaxPublicFileBytes)
		if err == nil {
			t.Fatal("ReadPublicFile accepted a FIFO")
		}
		if !strings.Contains(err.Error(), "regular file") {
			t.Errorf("error %q does not name the regular-file requirement", err)
		}
	})

	t.Run("rejects empty path and bad limit", func(t *testing.T) {
		if _, err := ReadPublicFile("  ", MaxPublicFileBytes); err == nil {
			t.Fatal("ReadPublicFile accepted an empty path")
		}
		p := filepath.Join(dir, "limit.pem")
		if err := os.WriteFile(p, []byte("fixture"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadPublicFile(p, 0); err == nil {
			t.Fatal("ReadPublicFile accepted a zero size limit")
		}
	})
}
