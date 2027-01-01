package setup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// State is the startup classification of an installation.
type State int

const (
	// Initialized: a config file exists at the resolved path. It is loaded
	// exactly as before; a corrupt or unreadable one fails startup and never
	// opens setup.
	Initialized State = iota
	// NeedsSetup: no config file and none of the files a setup creates exist.
	NeedsSetup
	// Refused: the state is not safely "empty" (or cannot be inspected);
	// startup fails closed with the returned error.
	Refused
)

// Detect classifies the installation for the resolved config path and the
// optional separate data directory (where setup puts auth.json).
//
// Only a missing config file can enter setup. A config that exists, whatever
// it contains and whether or not the auth store exists, is an initialized
// install: legacy or hand-written configs are not distinguishable from an
// operator mistake (for example a missing data volume), and reopening setup
// there could replace an admin. Leftover setup files (auth.json, store.key)
// without a config also refuse.
func Detect(configPath, dataDir string) (State, error) {
	if _, err := os.Lstat(configPath); err == nil {
		return Initialized, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return Refused, fmt.Errorf("cannot inspect config file %q: %w", configPath, err)
	}
	dir := filepath.Dir(configPath)
	leftovers := []string{filepath.Join(dir, "auth.json"), filepath.Join(dir, "store.key")}
	if dataDir != "" {
		leftovers = append(leftovers, filepath.Join(dataDir, "auth.json"))
	}
	for _, p := range leftovers {
		if _, err := os.Lstat(p); err == nil {
			return Refused, fmt.Errorf("config file %q is missing but %q exists; refusing to start setup over existing data. Restore the config or move the leftover files away", configPath, p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return Refused, fmt.Errorf("cannot inspect %q: %w", p, err)
		}
	}
	return NeedsSetup, nil
}
