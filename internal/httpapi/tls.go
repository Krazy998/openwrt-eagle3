package httpapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"eagle3-bridge/internal/sysmon"
)

// EnsureSelfSignedCert loads an existing TLS cert/key pair from disk if valid,
// or generates a new 10-year ECDSA P-256 self-signed certificate atomically.
func EnsureSelfSignedCert(certPath, keyPath, hostname string) (tls.Certificate, error) {
	if cert, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		if len(cert.Certificate) > 0 {
			if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil && time.Now().Before(leaf.NotAfter.Add(-24*time.Hour)) {
				return cert, nil
			}
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate ecdsa key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate cert serial: %w", err)
	}

	if hostname == "" {
		hostname, _ = os.Hostname()
	}
	if hostname == "" {
		hostname = "eagle3"
	}

	dnsNames := []string{hostname, "eagle3", "eagle3.local", "localhost"}
	ipAddrs := []net.IP{net.ParseIP("127.0.0.1")}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if v4 := ipn.IP.To4(); v4 != nil && !v4.IsLoopback() {
					ipAddrs = append(ipAddrs, v4)
				}
			}
		}
	}

	now := time.Now().Add(-10 * time.Minute) // tolerate slight boot clock skew before NTP sync
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   hostname,
			Organization: []string{"EAGLE-3 Clean OpenWrt"},
		},
		NotBefore:             now,
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create certificate: %w", err)
	}
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("marshal key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})

	if certPath != "" && keyPath != "" {
		if err := sysmon.WriteFileAtomic(certPath, certPEM, 0644); err != nil {
			return tls.Certificate{}, fmt.Errorf("write cert: %w", err)
		}
		if err := sysmon.WriteFileAtomic(keyPath, keyPEM, 0600); err != nil {
			return tls.Certificate{}, fmt.Errorf("write key: %w", err)
		}
	}

	return tls.X509KeyPair(certPEM, keyPEM)
}

// HTTPToHTTPSHandler serves /cgi-bin/post_manager directly over HTTP (for Home Assistant's
// built-in rainforest_eagle integration) and redirects all other Web Console traffic to HTTPS.
func HTTPToHTTPSHandler(httpsPort string, mainHandler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cgi-bin/post_manager" {
			mainHandler.ServeHTTP(w, r)
			return
		}
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		port := strings.TrimPrefix(httpsPort, ":")
		target := "https://" + host
		if port != "" && port != "443" {
			target += ":" + port
		}
		target += r.URL.RequestURI()
		http.Redirect(w, r, target, http.StatusFound)
	})
}
