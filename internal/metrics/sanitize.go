package metrics

import (
	"math"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

const (
	// MaxLabelRunes is the maximum rune length allowed for monitor names,
	// label values, tag names, and URLs.
	MaxLabelRunes = 200

	// Redacted is the placeholder used when sensitive data is removed.
	Redacted = "[redacted]"
)

var (
	inlineCredentialPatterns = []*regexp.Regexp{
		// PEM private keys
		regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`),
		// Uptime Kuma API keys (uk1_, uk2_, uk3_, ...)
		regexp.MustCompile(`\buk\d+_[A-Za-z0-9_-]{8,}\b`),
		// GitHub tokens
		regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`),
		// GitLab personal access tokens
		regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b`),
		// AWS access key IDs
		regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		// Slack tokens
		regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`),
		// Stripe / API secret key prefixes
		regexp.MustCompile(`\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{12,}\b`),
		regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}\b`),
		// JWTs (header.payload.signature)
		regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
		// Bearer / Basic authorization headers
		regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`),
		// Connection strings / URLs with embedded user:pass@host credentials
		regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^\s/@:]+:[^\s/@]+@[^\s]+`),
		// Inline key=value secret assignments
		regexp.MustCompile(`(?i)\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret|password|passwd|pwd|token)\s*[:=]\s*[^\s,;]+`),
	}

	hexTokenRE = regexp.MustCompile(`^[0-9a-fA-F]{32,}$`)

	sensitiveKeyTerms = []string{
		"secret",
		"token",
		"password",
		"passwd",
		"pwd",
		"apikey",
		"api_key",
		"auth",
		"credential",
		"cred",
		"bearer",
		"private_key",
		"access_key",
	}
)

// SanitizeText strips invalid UTF-8, Unicode control characters (Cc), and
// Unicode format characters (Cf, such as bidi overrides and zero-width chars),
// trims outer whitespace, and caps length to maxRunes runes.
func SanitizeText(s string, maxRunes int) string {
	if maxRunes <= 0 {
		maxRunes = MaxLabelRunes
	}
	valid := strings.ToValidUTF8(s, "")
	var b strings.Builder
	b.Grow(len(valid))
	for _, r := range valid {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
	}
	return capRunes(strings.TrimSpace(b.String()), maxRunes)
}

// SanitizeTagName strips control/format characters, keeps only [a-zA-Z0-9_],
// and caps the length to MaxLabelRunes.
func SanitizeTagName(s string) string {
	cleaned := SanitizeText(s, MaxLabelRunes)
	var b strings.Builder
	b.Grow(len(cleaned))
	for _, r := range cleaned {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		}
	}
	return capRunes(b.String(), MaxLabelRunes)
}

// SanitizeTagValue sanitizes a tag value and redacts values whose tag name or
// content looks like a credential or token.
func SanitizeTagValue(tagName, rawVal string) string {
	cleaned := SanitizeText(rawVal, MaxLabelRunes)
	if cleaned == "" {
		return ""
	}
	if isSensitiveKeyName(tagName) || LooksLikeCredential(cleaned) {
		return Redacted
	}
	redacted := RedactInlineCredentials(cleaned)
	return capRunes(redacted, MaxLabelRunes)
}

// SanitizeDisplayText sanitizes monitor display fields (such as monitor_name),
// redacting credential-like strings while preserving normal printable text.
func SanitizeDisplayText(raw string) string {
	cleaned := SanitizeText(raw, MaxLabelRunes)
	if cleaned == "" {
		return ""
	}
	if LooksLikeCredential(cleaned) {
		return Redacted
	}
	return capRunes(RedactInlineCredentials(cleaned), MaxLabelRunes)
}

// SanitizeHostname sanitizes monitor_hostname, clearing Kuma's literal "null"
// placeholder and redacting credential-bearing values.
func SanitizeHostname(raw string) string {
	cleaned := SanitizeText(raw, MaxLabelRunes)
	if cleaned == "" || strings.EqualFold(cleaned, "null") {
		return ""
	}
	if strings.Contains(cleaned, "@") || strings.Contains(cleaned, "://") || LooksLikeCredential(cleaned) {
		return Redacted
	}
	return capRunes(RedactInlineCredentials(cleaned), MaxLabelRunes)
}

// SanitizePort sanitizes monitor_port, clearing Kuma's literal "null"
// placeholder and keeping valid TCP/UDP port numbers (1-65535).
func SanitizePort(raw string) string {
	cleaned := SanitizeText(raw, 16)
	if cleaned == "" || strings.EqualFold(cleaned, "null") {
		return ""
	}
	p, err := strconv.Atoi(cleaned)
	if err != nil || p < 1 || p > 65535 {
		return ""
	}
	return strconv.Itoa(p)
}

// SanitizeURL keeps only http/https URLs with a non-empty host, strips
// userinfo, query parameters, and fragments, replaces push monitor token paths
// with /[redacted], redacts credential-looking path segments, and caps length.
func SanitizeURL(raw, monitorType string) string {
	// Strip control/format characters with a generous pre-parse budget so a long
	// query string does not truncate the origin before stripping.
	cleaned := SanitizeText(raw, 4096)
	if cleaned == "" || strings.EqualFold(cleaned, "null") {
		return ""
	}

	u, err := url.Parse(cleaned)
	if err != nil {
		return ""
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	if u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
		return ""
	}

	origin := scheme + "://" + u.Host

	// Push monitor URLs carry secret push tokens in their path.
	if strings.EqualFold(strings.TrimSpace(monitorType), "push") || isPushTokenPath(u.Path) || isPushTokenPath(u.EscapedPath()) {
		return SanitizeText(origin+"/"+Redacted, MaxLabelRunes)
	}

	// Use EscapedPath so percent-encoded bytes (e.g. %0A, %00, %E2%80%AE, %3F, %23)
	// cannot decode into literal control/bidi characters or query/fragment delimiters.
	escapedPath := sanitizeURLPath(u.EscapedPath())
	return SanitizeText(origin+escapedPath, MaxLabelRunes)
}

// LooksLikeCredential reports whether val as a whole appears to be a secret,
// API key, JWT, credential-bearing URI, or high-entropy opaque token.
func LooksLikeCredential(val string) bool {
	s := strings.TrimSpace(val)
	if s == "" {
		return false
	}
	for _, re := range inlineCredentialPatterns {
		if loc := re.FindStringIndex(s); loc != nil && loc[0] == 0 && loc[1] == len(s) {
			return true
		}
	}
	return looksLikeOpaqueToken(s)
}

// RedactInlineCredentials replaces any credential/token substrings within s
// with "[redacted]".
func RedactInlineCredentials(s string) string {
	out := s
	for _, re := range inlineCredentialPatterns {
		out = re.ReplaceAllString(out, Redacted)
	}
	return out
}

func isPushTokenPath(path string) bool {
	lower := strings.ToLower(path)
	return lower == "/api/push" || strings.HasPrefix(lower, "/api/push/") || strings.Contains(lower, "/api/push/")
}

func sanitizeURLPath(escapedPath string) string {
	if escapedPath == "" || escapedPath == "/" {
		return escapedPath
	}
	parts := strings.Split(escapedPath, "/")
	for i, seg := range parts {
		if seg == "" {
			continue
		}
		if LooksLikeCredential(seg) || hasInlineCredential(seg) {
			parts[i] = Redacted
			continue
		}
		if unescaped, err := url.PathUnescape(seg); err == nil {
			if LooksLikeCredential(unescaped) || hasInlineCredential(unescaped) {
				parts[i] = Redacted
			}
		}
	}
	return strings.Join(parts, "/")
}

func hasInlineCredential(s string) bool {
	for _, re := range inlineCredentialPatterns {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

func isSensitiveKeyName(name string) bool {
	lower := strings.ToLower(name)
	for _, term := range sensitiveKeyTerms {
		if strings.Contains(lower, term) {
			return true
		}
	}
	return false
}

func looksLikeOpaqueToken(s string) bool {
	if len(s) < 32 {
		return false
	}
	for _, r := range s {
		if unicode.IsSpace(r) {
			return false
		}
	}
	if hexTokenRE.MatchString(s) {
		return true
	}

	var hasLower, hasUpper, hasDigit bool
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= '0' && r <= '9':
			hasDigit = true
		case r == '+' || r == '/' || r == '=' || r == '_' || r == '-' || r == '.':
			// allowed token characters
		default:
			return false
		}
	}

	// Require mixed case + digits and high Shannon entropy to avoid false
	// positives on normal lowercase slugs or hyphenated identifiers.
	if hasLower && hasUpper && hasDigit && shannonEntropy(s) >= 3.8 {
		return true
	}
	return false
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	total := float64(len(s))
	var entropy float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func capRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || len(s) <= maxRunes {
		return s
	}
	n := 0
	for i := range s {
		if n == maxRunes {
			return s[:i]
		}
		n++
	}
	return s
}
