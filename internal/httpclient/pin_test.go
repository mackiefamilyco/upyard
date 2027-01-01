package httpclient

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/secret"
)

func TestSelfSignedPin(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"other.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour).Truncate(time.Second)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	wrong := strings.Repeat("00", 32)
	for _, tc := range []struct {
		name, pin string
		skip, ok  bool
	}{
		{"default", "", false, false},
		{"pin", fmt.Sprintf("%X", digest), false, true},
		{"wrong", wrong, false, false},
		{"skip", "", true, true},
		{"both", wrong, true, false},
		{"both-valid", strings.ReplaceAll(fmt.Sprintf("% x", digest[:]), " ", ":"), true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expiry := make(chan time.Time, 1)
			c, err := New(Options{BaseURL: "https://kuma.example", APIKey: secret.New("test"),
				TLSFingerprintSHA256: tc.pin, TLSSkipVerify: tc.skip,
				PinnedExpiry: func(v time.Time) { expiry <- v }})
			if err != nil {
				t.Fatal(err)
			}
			tr := c.httpClient.Transport.(*readOnlyMetricsTransport).base.(*http.Transport)
			tr.DialContext = func(context.Context, string, string) (net.Conn, error) {
				a, b := net.Pipe()
				go func() {
					defer func() { _ = b.Close() }()
					s := tls.Server(b, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
					if _, err := http.ReadRequest(bufio.NewReader(s)); err == nil && s.ConnectionState().ServerName == "kuma.example" {
						_, _ = io.WriteString(s, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
					}
				}()
				return a, nil
			}
			_, err = c.FetchMetrics(context.Background())
			if (err == nil) != tc.ok || err != nil && ErrorClassOf(err) != string(ErrClassTLS) {
				t.Fatalf("unexpected fetch result %v", err)
			}
			if tc.ok && tc.pin != "" && (len(expiry) != 1 || !(<-expiry).Equal(cert.NotAfter)) {
				t.Fatal("missing pinned expiry")
			}
		})
	}
}
