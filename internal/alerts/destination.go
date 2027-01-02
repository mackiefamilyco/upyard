package alerts

import (
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"net/url"
	"strings"

	"github.com/mackiefamilyco/upyard/internal/secret"
)

// Destination is a fully validated alert destination. Its address, topic and
// token never appear when it is formatted or logged; only the label does.
type Destination struct {
	label    string
	typ      string
	endpoint secret.Secret // POST target; secret for discord, origin for ntfy
	host     string        // lowercase host (no port), for non-secret diagnostics only
	topic    secret.Secret
	token    secret.Secret
	names    bool
	private  bool
	http     bool
	caFile   string
	files    SecretFiles
	ca       *x509.CertPool
}

// Label returns the safe identifier.
func (d Destination) Label() string { return d.label }

// Type returns TypeDiscord or TypeNtfy.
func (d Destination) Type() string { return d.typ }

// IncludeMonitorNames reports whether monitor names may be sent.
func (d Destination) IncludeMonitorNames() bool { return d.names }

// AllowPrivateNetwork reports the per-destination private network opt-in.
func (d Destination) AllowPrivateNetwork() bool { return d.private }

// PlainHTTP reports whether messages (and any token) travel unencrypted.
func (d Destination) PlainHTTP() bool { return strings.HasPrefix(d.endpoint.Value(), "http://") }

// HasToken reports whether an ntfy token is configured.
func (d Destination) HasToken() bool { return !d.token.IsZero() }

// CAFile returns the configured CA bundle path ("" if none).
func (d Destination) CAFile() string { return d.caFile }

// SecretFiles holds the paths of a destination's secret files. Paths are not
// secrets; their contents never leave the Destination.
type SecretFiles struct{ URL, Topic, Token string }

// SecretFiles returns the configured secret file paths (for auditing).
func (d Destination) SecretFiles() SecretFiles { return d.files }

// ServerScheme returns "https" or "http" for ntfy destinations, "" otherwise.
func (d Destination) ServerScheme() string {
	if d.typ != TypeNtfy {
		return ""
	}
	if u, err := url.Parse(d.endpoint.Value()); err == nil {
		return u.Scheme
	}
	return ""
}

// ServerHost returns the lowercase ntfy server host (no port, no path), ""
// for other types. The Discord host is never reported here.
func (d Destination) ServerHost() string {
	if d.typ != TypeNtfy {
		return ""
	}
	return d.host
}

// String, GoString, Format and LogValue expose the label only.
func (d Destination) String() string   { return "alert destination " + d.label }
func (d Destination) GoString() string { return d.String() }
func (d Destination) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, d.String())
}
func (d Destination) LogValue() slog.Value { return slog.StringValue(d.label) }

// StartupWarning returns a non-secret warning to log at startup for a
// destination that needs one, or "".
func (d Destination) StartupWarning() string {
	if d.PlainHTTP() {
		msg := "alert destination " + d.label + " uses plain http: alert messages"
		if d.HasToken() {
			msg += " and the access token"
		}
		return msg + " travel unencrypted"
	}
	return ""
}

// NewDestination validates spec strictly. Errors name the label only.
func NewDestination(s Spec) (Destination, error) {
	if err := ValidateLabel(s.Label); err != nil {
		return Destination{}, err
	}
	fail := func(msg string) (Destination, error) {
		return Destination{}, fmt.Errorf("destination %q: %s", s.Label, msg)
	}
	d := Destination{
		label: s.Label, typ: s.Type, names: s.IncludeMonitorNames,
		private: s.AllowPrivateNetwork, http: s.AllowHTTP, caFile: s.CAFile,
		files: SecretFiles{URL: s.URLFile, Topic: s.TopicFile, Token: s.TokenFile},
	}
	switch s.Type {
	case TypeDiscord:
		if s.AllowHTTP {
			return fail("allow_http is only supported for ntfy")
		}
		if s.Server != "" || !s.Topic.IsZero() || !s.Token.IsZero() {
			return fail("server, topic_file and token_file are only supported for ntfy")
		}
		norm, err := ValidateDiscordURL(s.URL.Value())
		if err != nil {
			return fail(err.Error())
		}
		d.endpoint = secret.New(norm)
		d.host = discordHost
		d.private = false // Discord is always public-only
	case TypeNtfy:
		if !s.URL.IsZero() {
			return fail("url_file is only supported for discord")
		}
		origin, err := ValidateNtfyServer(s.Server, s.AllowHTTP)
		if err != nil {
			return fail(err.Error())
		}
		if err := ValidateTopic(s.Topic.Value()); err != nil {
			return fail(err.Error())
		}
		if !s.Token.IsZero() {
			if err := ValidateToken(s.Token.Value()); err != nil {
				return fail(err.Error())
			}
		}
		u, _ := url.Parse(origin)
		d.endpoint = secret.New(origin)
		d.host = u.Hostname()
		d.topic, d.token = s.Topic, s.Token
		if s.AllowHTTP && !s.AllowPrivateNetwork {
			return fail("allow_http requires allow_private_network (plain http is only ever sent to private addresses)")
		}
		if ip, perr := netip.ParseAddr(d.host); perr == nil {
			switch Classify(ip) {
			case ClassBlocked:
				return fail("server address is never permitted (loopback, link-local, unspecified, multicast, metadata, documentation or reserved ranges)")
			case ClassPrivate:
				if !s.AllowPrivateNetwork {
					return fail("server is a private address; set allow_private_network to allow it")
				}
			default:
				if u.Scheme == "http" {
					return fail("plain http is only allowed to private addresses")
				}
			}
		}
	default:
		return fail(`type must be "discord" or "ntfy"`)
	}
	if s.CAFile != "" {
		pem, err := secret.ReadPublicFile(s.CAFile, secret.MaxPublicFileBytes)
		if err != nil {
			return fail("cannot read ca_file: " + err.Error())
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return fail("ca_file contains no valid PEM certificates")
		}
		d.ca = pool
	}
	return d, nil
}

// AllowHTTP reports the per-destination allow_http option as configured.
func (d Destination) AllowHTTP() bool { return d.http }
