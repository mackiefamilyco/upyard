package alerts

import (
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/mackiefamilyco/upyard/internal/secret"
)

// Destination types.
const (
	TypeDiscord = "discord"
	TypeNtfy    = "ntfy"
)

const discordHost = "discord.com"

var (
	discordPathRE = regexp.MustCompile(`^/api/webhooks/[0-9]{1,25}/[A-Za-z0-9_-]{1,200}$`)
	topicRE       = regexp.MustCompile(`^[-_A-Za-z0-9]{1,64}$`)
	tokenRE       = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]{1,256}$`)
	labelRE       = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	hostnameRE    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
)

// The validators below deliberately return fixed messages: a webhook URL,
// topic or token must never be echoed into an error.

// ValidateLabel checks a destination label (a safe identifier for logs/UI).
func ValidateLabel(label string) error {
	if !labelRE.MatchString(label) {
		return errors.New("label must be 1-64 characters of letters, digits, '.', '_' or '-'")
	}
	return nil
}

// ValidateDiscordURL validates a Discord webhook URL and returns its
// normalized form (https://discord.com/api/webhooks/<id>/<token>).
func ValidateDiscordURL(raw string) (string, error) {
	const bad = "discord webhook url must be https://discord.com/api/webhooks/<id>/<token> with nothing else (no userinfo, port other than 443, query or fragment)"
	if raw == "" || strings.ContainsAny(raw, "?#%\\ \t\r\n\x00") {
		return "", errors.New(bad)
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || u.RawFragment != "" || u.RawPath != "" {
		return "", errors.New(bad)
	}
	if u.Scheme != "https" { // url.Parse lowercases the scheme
		return "", errors.New(bad)
	}
	host := strings.ToLower(u.Host)
	if host != discordHost && host != discordHost+":443" {
		return "", errors.New(bad)
	}
	if !discordPathRE.MatchString(u.Path) {
		return "", errors.New(bad)
	}
	return "https://" + discordHost + u.Path, nil
}

// ValidateTopic checks an ntfy topic.
func ValidateTopic(topic string) error {
	if !topicRE.MatchString(topic) {
		return errors.New("ntfy topic must match ^[-_A-Za-z0-9]{1,64}$")
	}
	return nil
}

// ValidateToken checks an ntfy access token (sent as a bearer token).
func ValidateToken(tok string) error {
	if !tokenRE.MatchString(tok) {
		return errors.New("ntfy token has unsupported characters or length")
	}
	return nil
}

// ValidateNtfyServer validates an ntfy server origin (scheme://host[:port])
// and returns the normalized origin. https is required unless allowHTTP.
func ValidateNtfyServer(raw string, allowHTTP bool) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("ntfy server is required")
	}
	if strings.ContainsAny(raw, "?#%\\ \t\r\n\x00@") {
		return "", errors.New("ntfy server must be an origin only (scheme://host[:port]) without userinfo, query or fragment")
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || u.RawFragment != "" || u.RawPath != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("ntfy server must be an origin only (scheme://host[:port])")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !allowHTTP {
			return "", errors.New("plain http ntfy server is rejected unless allow_http is true")
		}
	default:
		return "", errors.New("ntfy server scheme must be https (or http with allow_http)")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", errors.New("ntfy server must include a host")
	}
	if ip, perr := netip.ParseAddr(host); perr == nil {
		if ip.Zone() != "" {
			return "", errors.New("ntfy server host must not carry an IPv6 zone")
		}
	} else if len(host) > 253 || !hostnameRE.MatchString(host) {
		return "", errors.New("ntfy server host is not a valid hostname")
	}
	if p := u.Port(); p != "" {
		n, perr := strconv.Atoi(p)
		if perr != nil || n < 1 || n > 65535 {
			return "", errors.New("ntfy server port must be 1-65535")
		}
	}
	hostPort := host
	if strings.Contains(host, ":") {
		hostPort = "[" + host + "]"
	}
	if p := u.Port(); p != "" {
		hostPort += ":" + p
	}
	return u.Scheme + "://" + hostPort, nil
}

// Spec is the unvalidated description of one destination.
type Spec struct {
	Label  string
	Type   string
	URL    secret.Secret // discord: webhook URL
	Server string        // ntfy: origin (not secret)
	Topic  secret.Secret // ntfy
	Token  secret.Secret // ntfy, optional

	IncludeMonitorNames bool
	AllowPrivateNetwork bool
	AllowHTTP           bool
	CAFile              string

	// Source file paths (not secrets), kept only for non-secret auditing.
	URLFile, TopicFile, TokenFile string
}
