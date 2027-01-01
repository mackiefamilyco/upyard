package main

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/mackiefamilyco/upyard/internal/authstore"
	"github.com/mackiefamilyco/upyard/internal/config"
	"github.com/mackiefamilyco/upyard/internal/httpclient"
	firstrun "github.com/mackiefamilyco/upyard/internal/setup"
)

// webInstance is one Uptime Kuma instance as submitted by the setup form.
type webInstance struct {
	Name, URL, APIKey, LinkURL string
	AllowHTTP                  bool
	CAFile, Fingerprint        string
	SkipVerify                 bool
}

// webSetupInput is everything the browser setup form collects.
type webSetupInput struct {
	Username, Password string
	ListenAddr         string
	CookieSecure       bool
	Instances          []webInstance
}

// webInstall creates a complete installation from browser input through the
// same prepare/commit path as `upyard init`: identical files and modes,
// directory and ownership checks, startup-loader validation, and rollback of
// everything created on any failure. Existing files are never overwritten
// (publish links exclusively), and Detect is re-checked first so an install
// that appeared since startup is never touched.
func webInstall(path, dataDir string, in webSetupInput, out io.Writer) error {
	if st, err := firstrun.Detect(path, dataDir); err != nil {
		return err
	} else if st != firstrun.NeedsSetup {
		return errors.New("already initialized; setup is closed")
	}
	user := strings.TrimSpace(in.Username)
	if user == "" {
		user = config.DefaultAuthUsername
	}
	if err := authstore.ValidateUsername(user); err != nil {
		return err
	}
	if err := validAdminPassword(in.Password); err != nil {
		return err
	}
	if len(in.Instances) == 0 {
		return errors.New("at least one Uptime Kuma instance is required")
	}
	listen := strings.TrimSpace(in.ListenAddr)
	if listen == "" {
		listen = config.DefaultListenAddr
	}
	spec := installSpec{
		ListenAddr: listen, CookieSecure: in.CookieSecure,
		Files: map[string][]byte{}, User: user, Password: in.Password,
	}
	seen := map[string]struct{}{}
	for i, w := range in.Instances {
		inst, keyFile, keyData, err := w.build(i + 1)
		if err != nil {
			return fmt.Errorf("instance %d: %w", i+1, err)
		}
		if _, dup := seen[w.Name]; dup {
			return fmt.Errorf("duplicate instance name %q", w.Name)
		}
		seen[w.Name] = struct{}{}
		spec.Instances = append(spec.Instances, inst)
		spec.Files[keyFile] = keyData
	}
	ins, err := prepareInstall(path, dataDir, out)
	if err != nil {
		return err
	}
	return ins.commit(spec)
}

// build validates one instance with the wizard's rules and returns the config
// object plus its API key file (file mode only; env mode is not offered in
// the browser).
func (w webInstance) build(num int) (map[string]any, string, []byte, error) {
	if err := validInstanceName(w.Name); err != nil {
		return nil, "", nil, err
	}
	if _, err := config.ValidateOriginURL(w.URL, true); err != nil {
		return nil, "", nil, err
	}
	isHTTP := strings.HasPrefix(strings.ToLower(w.URL), "http://")
	if isHTTP && !w.AllowHTTP {
		return nil, "", nil, errors.New("plain HTTP requires explicit consent")
	}
	if strings.TrimSpace(w.APIKey) == "" {
		return nil, "", nil, errors.New("API key must not be empty")
	}
	if err := validLinkURL(w.LinkURL); err != nil {
		return nil, "", nil, err
	}
	keyFile := fmt.Sprintf("kuma-%d.key", num)
	inst := map[string]any{"name": w.Name, "url": w.URL, "api_key_file": keyFile}
	if w.AllowHTTP {
		inst["allow_http"] = true
	}
	if w.LinkURL != "" {
		inst["link_url"] = w.LinkURL
	}
	if !w.AllowHTTP {
		// Same precedence as the wizard: CA file, else pin, else skip-verify.
		switch {
		case w.CAFile != "":
			inst["ca_file"] = w.CAFile
		case w.Fingerprint != "":
			if _, err := httpclient.ParseFingerprint(w.Fingerprint); err != nil {
				return nil, "", nil, err
			}
			inst["tls_fingerprint_sha256"] = w.Fingerprint
		case w.SkipVerify:
			inst["tls_skip_verify"] = true
		}
	}
	return inst, keyFile, []byte(w.APIKey + "\n"), nil
}

// announceSetupCode prints the one-time setup code to the log stream. This is
// the only place the code is ever shown: never the web UI, never a file.
func announceSetupCode(logger *slog.Logger, code string, expires time.Time) {
	logger.Warn("first-run setup is open: enter this one-time setup code in the browser to create the admin account; anyone who can read these logs can claim setup, so keep the listener on a trusted network until it is done",
		slog.String("setup_code", code),
		slog.Time("expires_at", expires.UTC()))
}
