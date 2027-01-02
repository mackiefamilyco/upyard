package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestSetupInterruptedAtPromptRollsBack simulates the reviewed case: the
// wizard is interrupted (SIGINT/SIGTERM) while sitting at a prompt. The run
// must abort and roll back the directories it already created instead of
// leaving them behind for the operator to clean up.
func TestSetupInterruptedAtPromptRollsBack(t *testing.T) {
	root := secureDir(t)
	cfgDir := filepath.Join(root, "new", "cfg")
	fastInitHash(t)

	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stdinR.Close() }()
	defer func() { _ = stdinW.Close() }()
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = outR.Close() }()
	defer func() { _ = outW.Close() }()

	sig := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() {
		done <- setupWithSignals(filepath.Join(cfgDir, "config.json"), "", stdinR, outW, sig)
	}()

	// Wait until the wizard is prompting, then interrupt it. The read runs
	// in its own goroutine so a setup that fails before prompting surfaces
	// as a test failure instead of a read that blocks forever.
	prompt := make(chan struct{})
	go func() {
		var seen strings.Builder
		buf := make([]byte, 4096)
		for {
			n, err := outR.Read(buf)
			seen.Write(buf[:n])
			if strings.Contains(seen.String(), "Listen address") {
				close(prompt)
				// Keep draining so rollback notes can never fill the pipe.
				_, _ = io.Copy(io.Discard, outR)
				return
			}
			if err != nil {
				return
			}
		}
	}()

	select {
	case <-prompt:
	case err := <-done:
		t.Fatalf("setup finished before prompting: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("wizard did not reach its first prompt in time")
	}
	sig <- syscall.SIGTERM

	select {
	case err := <-done:
		if !errors.Is(err, errInterrupted) {
			t.Fatalf("err = %v, want errInterrupted", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("setup did not return after SIGTERM")
	}
	if _, err := os.Lstat(filepath.Join(root, "new")); !os.IsNotExist(err) {
		t.Fatalf("created directories left behind after interruption: %v", err)
	}
}

// TestSetupInterruptedMidPublishRollsBack interrupts the run after the
// private files are published but before the config lands: everything created
// or published must be removed again.
func TestSetupInterruptedMidPublishRollsBack(t *testing.T) {
	root := secureDir(t)
	cfgDir := filepath.Join(root, "cfg")
	fastInitHash(t)
	sig := make(chan os.Signal, 1)
	setupHook = func(stage string) error {
		if stage == "files-published" {
			// Interrupt after the private files exist but before the config
			// is published. The signal goroutine needs a moment to record the
			// interruption before the wizard's next check; the check runs
			// right after this hook returns, so a generous bound is safe.
			sig <- syscall.SIGINT
			time.Sleep(100 * time.Millisecond)
		}
		return nil
	}
	t.Cleanup(func() { setupHook = nil })
	var out bytes.Buffer
	err := setupWithSignals(filepath.Join(cfgDir, "config.json"), "", strings.NewReader(wizardAnswersOneHTTPSInstance), &out, sig)
	if !errors.Is(err, errInterrupted) {
		t.Fatalf("err = %v, want errInterrupted", err)
	}
	for _, n := range []string{"config.json", "auth.json", "store.key", "kuma-1.key"} {
		if _, err := os.Lstat(filepath.Join(cfgDir, n)); !os.IsNotExist(err) {
			t.Errorf("%s left behind after interruption: %v", n, err)
		}
	}
	if _, err := os.Lstat(cfgDir); !os.IsNotExist(err) {
		t.Errorf("created directory left behind after interruption: %v", err)
	}
}

// TestSetupInterruptedDuringPrepareRollsBack interrupts the run while the
// target directories are being created; they must be removed again.
func TestSetupInterruptedDuringPrepareRollsBack(t *testing.T) {
	root := secureDir(t)
	cfgDir := filepath.Join(root, "a", "cfg")
	fastInitHash(t)
	sig := make(chan os.Signal, 1)
	sig <- syscall.SIGTERM
	var out bytes.Buffer
	err := setupWithSignals(filepath.Join(cfgDir, "config.json"), "", strings.NewReader(wizardAnswersOneHTTPSInstance), &out, sig)
	if !errors.Is(err, errInterrupted) {
		t.Fatalf("err = %v, want errInterrupted", err)
	}
	if _, err := os.Lstat(filepath.Join(root, "a")); !os.IsNotExist(err) {
		t.Fatalf("created directories left behind after interruption: %v", err)
	}
}
