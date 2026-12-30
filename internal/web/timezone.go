package web

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mackiefamilyco/upyard/internal/audit"
	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/authstore"
	"github.com/mackiefamilyco/upyard/internal/config"
	"github.com/mackiefamilyco/upyard/internal/tz"
)

// errTimezoneUnchanged aborts an Update before any write when the requested
// zone equals the user's current value.
var errTimezoneUnchanged = errors.New("time zone unchanged")

type timezoneAccountView struct {
	StoreConfigured bool
	InstanceZone    string
	PersonalZone    string
	EffectiveZone   string
	Inherited       bool
	SelectedZone    string
	Options         []string
	ErrorMessage    string
}

func (s *Server) instanceTimezoneName() string {
	if s.timezone == nil || strings.TrimSpace(s.timezone.String()) == "" {
		return tz.UTC
	}
	return s.timezone.String()
}

func (s *Server) updateAuthStore(fn func(doc *authstore.Document) error) (string, bool, error) {
	if s.authStoreUpdate != nil {
		return s.authStoreUpdate(s.now(), fn)
	}
	if s.authReloader == nil {
		return "", false, authstore.ErrStoreFileNotConfigured
	}
	return s.authReloader.Update(s.now(), fn)
}

func (s *Server) buildTimezoneAccountView(authDoc *authstore.Document, sess *auth.Session, errMsg string) timezoneAccountView {
	storeConfigured := s.authReloader != nil && strings.TrimSpace(s.authReloader.StoreFile()) != ""
	instZone := s.instanceTimezoneName()
	personalZone := ""
	if authDoc != nil && sess != nil {
		if z, err := authDoc.UserTimezone(sess.Username); err == nil && z != "" {
			if _, loadErr := tz.Load(z); loadErr == nil {
				personalZone = z
			}
		}
	}
	inherited := personalZone == ""
	effectiveZone := instZone
	if !inherited {
		effectiveZone = personalZone
	}
	return timezoneAccountView{
		StoreConfigured: storeConfigured,
		InstanceZone:    instZone,
		PersonalZone:    personalZone,
		EffectiveZone:   effectiveZone,
		Inherited:       inherited,
		SelectedZone:    effectiveZone,
		Options:         buildTimezoneOptions(instZone, personalZone),
		ErrorMessage:    errMsg,
	}
}

func buildTimezoneOptions(extraZones ...string) []string {
	zones := tz.SupportedZones()
	for _, z := range extraZones {
		z = strings.TrimSpace(z)
		if z == "" || z == tz.UTC {
			continue
		}
		if _, err := tz.Validate(z); err != nil {
			continue
		}
		found := false
		for _, existing := range zones {
			if existing == z {
				found = true
				break
			}
		}
		if !found {
			zones = append(zones, z)
		}
	}
	if len(zones) > 1 {
		// Keep "UTC" pinned first and sort the IANA names alphabetically.
		sort.Strings(zones[1:])
	}
	return zones
}

func (s *Server) handleAccountTimezone(w http.ResponseWriter, r *http.Request) {
	if s.authCfg.Mode != config.AuthModePassword {
		http.NotFound(w, r)
		return
	}
	if !allowMethods(w, r, http.MethodPost) {
		return
	}

	sess, ok := s.requireAuth(w, r, false)
	if !ok {
		return
	}
	if !auth.CheckSameOrigin(r) {
		s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Cross-origin time-zone request rejected.", sess)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxFormBodyBytes)
	if err := r.ParseForm(); err != nil {
		s.renderErrorPage(w, r, http.StatusBadRequest, "Bad Request", "Invalid form submission.", sess)
		return
	}
	if !auth.ConstantTimeEqual(sess.CSRFToken, r.PostForm.Get("csrf_token")) {
		s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Missing or invalid CSRF token.", sess)
		return
	}

	authDoc, err := s.syncCredentials()
	if err != nil {
		s.logger.Error("failed to reload credentials before timezone update", slog.String("error", err.Error()))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	if s.authReloader == nil || strings.TrimSpace(s.authReloader.StoreFile()) == "" {
		s.renderAccountPageWithTimezoneError(w, r, http.StatusBadRequest, sess, authDoc, "", nil, "", "Personal display time zones require auth.store_file to be configured.")
		return
	}

	// Derive the target user solely from the authenticated session; ignore any
	// user/username parameters supplied by the client.
	username := sess.Username
	action := strings.TrimSpace(r.PostForm.Get("action"))

	var (
		validatedZone string
		isClear       bool
	)
	switch action {
	case "clear":
		isClear = true
	case "", "set":
		rawZone := strings.TrimSpace(r.PostForm.Get("timezone"))
		if rawZone == "" {
			s.renderAccountPageWithTimezoneError(w, r, http.StatusBadRequest, sess, authDoc, "", nil, "", "Choose UTC or a valid IANA time zone (for example Europe/Berlin), or select Use instance default.")
			return
		}
		validated, verr := tz.Validate(rawZone)
		if verr != nil {
			s.renderAccountPageWithTimezoneError(w, r, http.StatusBadRequest, sess, authDoc, "", nil, "", fmt.Sprintf("Invalid time zone %q. Choose UTC or a valid IANA time zone (for example Europe/Berlin).", rawZone))
			return
		}
		validatedZone = validated
	default:
		s.renderAccountPageWithTimezoneError(w, r, http.StatusBadRequest, sess, authDoc, "", nil, "", "Invalid time-zone action.")
		return
	}

	// Light per-user rate limit (after authentication, origin, CSRF and input validation)
	// so a signed-in user cannot drive unbounded store rewrites.
	if okRate, wait := s.tzLimiter.allow(sess.Username, s.now(), accountTimezoneRateLimit, accountTimezoneRateWindow); !okRate {
		retrySecs := int(wait/time.Second) + 1
		w.Header().Set("Retry-After", strconv.Itoa(retrySecs))
		w.Header().Set("Cache-Control", "no-store")
		s.renderErrorPage(w, r, http.StatusTooManyRequests, "Too Many Requests", "Too many time-zone changes. Please wait a moment and try again.", sess)
		return
	}

	_, externalReload, err := s.updateAuthStore(func(doc *authstore.Document) error {
		current, cerr := doc.UserTimezone(username)
		if cerr != nil {
			return cerr
		}
		if isClear {
			if current == "" {
				return errTimezoneUnchanged
			}
			return doc.ClearUserTimezone(username)
		}
		if current == validatedZone {
			return errTimezoneUnchanged
		}
		return doc.SetUserTimezone(username, validatedZone)
	})
	if errors.Is(err, errTimezoneUnchanged) {
		// Nothing to change: no rewrite, no backup, no audit event.
		notice := "timezone_updated"
		if isClear {
			notice = "timezone_cleared"
		}
		http.Redirect(w, r, "/account?notice="+notice, http.StatusSeeOther)
		return
	}
	if err != nil {
		switch {
		case errors.Is(err, authstore.ErrStoreChanged):
			s.logger.Warn("auth store changed while saving user display timezone",
				slog.String("username", username),
				slog.String("error", err.Error()),
			)
			s.renderAccountPageWithTimezoneError(w, r, http.StatusConflict, sess, authDoc, "", nil, "", "The authentication store changed while saving your time zone. Reload the page and try again.")
		case errors.Is(err, authstore.ErrStoreFileNotConfigured):
			s.renderAccountPageWithTimezoneError(w, r, http.StatusBadRequest, sess, authDoc, "", nil, "", "Personal display time zones require auth.store_file to be configured.")
		case errors.Is(err, authstore.ErrReadOnlyStore):
			s.logger.Warn("cannot save user display timezone on read-only auth store",
				slog.String("username", username),
				slog.String("error", err.Error()),
			)
			s.renderAccountPageWithTimezoneError(w, r, http.StatusServiceUnavailable, sess, authDoc, "", nil, "", "Cannot save your time zone because the authentication store is read-only. Make the store writable and try again.")
		case errors.Is(err, authstore.ErrLockUnsupported):
			s.logger.Error("cannot save user display timezone: auth store filesystem does not support file locking",
				slog.String("username", username),
				slog.String("error", err.Error()),
			)
			s.renderAccountPageWithTimezoneError(w, r, http.StatusServiceUnavailable, sess, authDoc, "", nil, "", "Cannot save your time zone because the authentication store is on a filesystem without file locking. The auth store must be placed on a local filesystem.")
		default:
			s.logger.Error("failed to update user display timezone",
				slog.String("username", username),
				slog.String("error", err.Error()),
			)
			s.renderAccountPageWithTimezoneError(w, r, http.StatusInternalServerError, sess, authDoc, "", nil, "", "Could not save your time zone. Please try again.")
		}
		return
	}

	if externalReload {
		// An external change landed mid-update and the write still succeeded;
		// existing sessions may reference stale credentials, so revoke them.
		s.sessions.Clear()
	}

	clientNet := s.clientNet(r)
	if isClear {
		s.logger.Info("user display timezone cleared",
			slog.String("action", "timezone-clear"),
			slog.String("username", username),
		)
		s.auditEvent(audit.Event{
			Event:     audit.EventUserTimezoneChanged,
			Outcome:   "success",
			Username:  username,
			ClientNet: clientNet,
			Details:   map[string]any{"action": "clear"},
		})
		http.Redirect(w, r, "/account?notice=timezone_cleared", http.StatusSeeOther)
		return
	}

	s.logger.Info("user display timezone updated",
		slog.String("action", "timezone-set"),
		slog.String("username", username),
		slog.String("timezone", validatedZone),
	)
	s.auditEvent(audit.Event{
		Event:     audit.EventUserTimezoneChanged,
		Outcome:   "success",
		Username:  username,
		ClientNet: clientNet,
		Details: map[string]any{
			"action":   "set",
			"timezone": validatedZone,
		},
	})
	http.Redirect(w, r, "/account?notice=timezone_updated", http.StatusSeeOther)
}
