package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	notes "github.com/mackiefamilyco/upyard"
	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/authstore"
	"github.com/mackiefamilyco/upyard/internal/config"
	"github.com/mackiefamilyco/upyard/internal/version"
)

const (
	// updateCheckInterval bounds how often the opt-in update check contacts
	// api.github.com; updateCheckTimeout keeps a slow check from stalling
	// shutdown or stacking requests.
	updateCheckInterval = 24 * time.Hour
	updateCheckTimeout  = 5 * time.Second

	latestReleaseURL = "https://api.github.com/repos/mackiefamilyco/upyard/releases/latest"
)

// stableRelease matches stable semver tags only: three numeric components
// without leading zeros and no pre-release or build metadata, with an
// optional leading "v".
var stableRelease = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

// newerStable reports whether candidate is a strictly newer stable release
// than current. Numeric components compare by value (0.1.10 > 0.1.9), so the
// comparison never relies on string sorting. Candidate tags with pre-release
// or build metadata are ignored, and a current version that is not a stable
// tag (dev builds, dirty trees) never produces an update banner.
func newerStable(candidate, current string) bool {
	a, b := stableRelease.FindStringSubmatch(candidate), stableRelease.FindStringSubmatch(current)
	if a == nil || b == nil {
		return false
	}
	for i := 1; i <= 3; i++ {
		if len(a[i]) != len(b[i]) {
			return len(a[i]) > len(b[i])
		}
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

// releaseCache remembers the newest published stable tag. Only the RunUpdates
// polling goroutine writes it, so the 24-hour interval gate needs no lock;
// readers use the atomic pointer.
type releaseCache struct {
	tag  atomic.Pointer[string]
	next time.Time
}

// newUpdateTransport builds the transport for the opt-in update check. It is
// a package variable so tests can prove the disabled code path never dials.
// Proxy is nil so the check can never be diverted through HTTP(S)_PROXY
// environment variables.
var newUpdateTransport = func() http.RoundTripper {
	return &http.Transport{DisableCompression: true, DisableKeepAlives: true, Proxy: nil}
}

// RunUpdates checks the GitHub releases API for a newer stable version once
// at startup and then once per updateCheckInterval until ctx is done. When
// update_check is disabled it returns before any request exists, and every
// failure mode is silent by design: a failed check simply keeps the last
// state. No identifiers beyond the version string are sent.
func (s *Server) RunUpdates(ctx context.Context, enabled bool) {
	if !enabled {
		return
	}
	transport := newUpdateTransport()
	s.updates.checkLatestRelease(ctx, transport, time.Now(), version.Version)
	ticker := time.NewTicker(updateCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.updates.checkLatestRelease(ctx, transport, time.Now(), version.Version)
		}
	}
}

func (c *releaseCache) checkLatestRelease(ctx context.Context, rt http.RoundTripper, now time.Time, current string) {
	if now.Before(c.next) {
		return
	}
	c.next = now.Add(updateCheckInterval)
	client := http.Client{
		Transport: rt,
		Timeout:   updateCheckTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, latestReleaseURL, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", version.UserAgent())
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return
	}
	var release struct {
		Tag string `json:"tag_name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&release); err != nil {
		return
	}
	if !stableRelease.MatchString(release.Tag) {
		return
	}
	if newerStable(release.Tag, current) {
		tag := release.Tag
		c.tag.Store(&tag)
	} else {
		c.tag.Store(nil)
	}
}

// runningTag normalizes the build version into release-tag form ("v0.1.0").
func runningTag() string {
	return "v" + strings.TrimPrefix(strings.TrimSpace(version.Version), "v")
}

// embeddedNotes resolves release notes compiled into the binary; it is a
// variable so tests can exercise rendering with controlled input.
var embeddedNotes = notes.For

// releaseNotes returns the embedded changelog section for the running
// release, or "" for dev builds and versions without a section.
func releaseNotes() string {
	return embeddedNotes(runningTag())
}

// lastSeenVersionKey is the per-user auth store extension field recording the
// release whose "What's new" panel the user dismissed. It lives in the
// forward-compatible per-user Extra map, so persisting it is a data change
// with no schema version bump: unknown fields survive every rewrite, older
// binaries preserve the field, and removing it restores the panel.
const lastSeenVersionKey = "last_seen_version"

// errAlreadySeen lets the dismiss update function skip the store rewrite when
// the user already dismissed the running release.
var errAlreadySeen = errors.New("release already seen")

func lastSeenVersion(u *authstore.User) string {
	if u == nil {
		return ""
	}
	var v string
	_ = json.Unmarshal(u.Extra[lastSeenVersionKey], &v)
	return v
}

// applyNotices fills the update banner and "What's new" panel fields for a
// signed-in dashboard view. Both stay hidden on dev builds: only stable
// running versions compare against release notes and update banners. The
// update banner is admin-only and reflects the cached opt-in release check;
// the panel appears once per release per user until its dismissal is
// persisted by handleWhatsNewDismiss.
func (s *Server) applyNotices(data *basePageData, username string) {
	tag := runningTag()
	if !stableRelease.MatchString(tag) {
		return
	}
	if cached := s.updates.tag.Load(); cached != nil && username == s.authCfg.Username {
		data.UpdateTag = *cached
	}
	if s.authReloader == nil || s.authReloader.StoreFile() == "" {
		return
	}
	body := releaseNotes()
	if body == "" {
		return
	}
	doc, err := s.syncCredentials()
	if err != nil {
		s.logger.Error("failed to load auth store for what's new panel", slog.String("error", err.Error()))
		return
	}
	i := doc.FindUser(username)
	if i < 0 || lastSeenVersion(&doc.Users[i]) == tag {
		return
	}
	data.Notes = body
	data.NotesVersion = tag
}

// handleWhatsNewDismiss persists the per-user dismissal of the "What's new"
// panel in the versioned auth store (0600 backup before rewrite) and
// redirects back to the dashboard. It requires CSRF and an authenticated
// session, is idempotent (dismissing an already-seen release leaves the store
// untouched), and never invalidates sessions as part of the write.
func (s *Server) handleWhatsNewDismiss(w http.ResponseWriter, r *http.Request) {
	if s.authCfg.Mode != config.AuthModePassword {
		http.NotFound(w, r)
		return
	}
	if !allowMethods(w, r, http.MethodPost) {
		return
	}
	if !auth.CheckSameOrigin(r) {
		s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Cross-origin request rejected.", nil)
		return
	}
	sess, ok := s.requireAuth(w, r, false)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBodyBytes)
	if err := r.ParseForm(); err != nil {
		s.renderErrorPage(w, r, http.StatusBadRequest, "Bad Request", "Invalid request.", sess)
		return
	}
	if !auth.ConstantTimeEqual(sess.CSRFToken, r.PostForm.Get("csrf_token")) {
		s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Invalid CSRF token.", sess)
		return
	}

	tag := runningTag()
	if !stableRelease.MatchString(tag) {
		// Nothing to dismiss on dev builds.
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	value, _ := json.Marshal(tag)
	_, externalReload, err := s.authReloader.Update(s.now(), func(doc *authstore.Document) error {
		i := doc.FindUser(sess.Username)
		if i < 0 {
			return authstore.ErrUserNotFound
		}
		if lastSeenVersion(&doc.Users[i]) == tag {
			return errAlreadySeen
		}
		if doc.Users[i].Extra == nil {
			doc.Users[i].Extra = make(map[string]json.RawMessage)
		}
		doc.Users[i].Extra[lastSeenVersionKey] = value
		return nil
	})
	if err != nil && !errors.Is(err, errAlreadySeen) {
		s.logger.Error("failed to persist what's new dismissal",
			slog.String("username", sess.Username),
			slog.String("error", err.Error()),
		)
		s.renderErrorPage(w, r, http.StatusInternalServerError, "Internal Error", "Could not save the dismissal. Please try again.", sess)
		return
	}
	if err == nil && externalReload {
		// An external change landed mid-update and the write still succeeded;
		// existing sessions may reference stale credentials, so revoke them.
		s.sessions.Clear()
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
