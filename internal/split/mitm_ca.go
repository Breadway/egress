package split

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Interceptor is the local certificate authority the split proxy uses to read
// the URL and the response of an HTTPS request. It exists so a path or
// category block on an otherwise allowed host is visible: a CONNECT tunnel
// only shows the host, never the page.
//
// The CA is trusted only where the operator installs it. The private key stays
// in the egress directory and is never sent anywhere.
type Interceptor struct {
	dir   string
	cert  *x509.Certificate
	key   *ecdsa.PrivateKey
	caPEM []byte

	mu     sync.Mutex
	leaves map[string]*tls.Certificate
}

const (
	mitmCAPEM       = "mitm-ca.pem"
	mitmCAKey       = "mitm-ca.key"
	mitmLeafTTL     = 30 * 24 * time.Hour
	mitmCAName      = "egress local interception"
	mitmCAOrg       = "egress"
	mitmCAValid     = 10 * 365 * 24 * time.Hour
	mitmRenewBefore = time.Hour
)

// LoadOrCreateInterceptor loads the CA from dir, creating a fresh one on first
// use. The CA key is written to a separate file with owner-only permissions.
func LoadOrCreateInterceptor(dir string) (*Interceptor, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("interceptor needs a directory")
	}
	certPath := filepath.Join(dir, mitmCAPEM)
	keyPath := filepath.Join(dir, mitmCAKey)
	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
	if certErr == nil && keyErr == nil {
		cert, err := parseCACertificate(certPEM)
		if err != nil {
			return nil, err
		}
		key, err := parseCAKey(keyPEM)
		if err != nil {
			return nil, err
		}
		return &Interceptor{
			dir: dir, cert: cert, key: key, caPEM: certPEM,
			leaves: map[string]*tls.Certificate{},
		}, nil
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: mitmCAName, Organization: []string{mitmCAOrg}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(mitmCAValid),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return nil, err
	}
	return &Interceptor{
		dir: dir, cert: cert, key: key, caPEM: certPEM,
		leaves: map[string]*tls.Certificate{},
	}, nil
}

func parseCACertificate(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("interceptor CA is not a certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

func parseCAKey(data []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("interceptor key is not PEM")
	}
	switch block.Type {
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(block.Bytes)
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		ec, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("interceptor key is not ECDSA")
		}
		return ec, nil
	}
	return nil, fmt.Errorf("unsupported key block %q", block.Type)
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 120)
	return rand.Int(rand.Reader, limit)
}

// CAPEM is the certificate a browser must trust.
func (i *Interceptor) CAPEM() []byte { return append([]byte(nil), i.caPEM...) }

// Fingerprint is the SHA-256 of the CA certificate, for support messages.
func (i *Interceptor) Fingerprint() string {
	sum := sha256.Sum256(i.cert.Raw)
	return hex.EncodeToString(sum[:])
}

// thumbprint is the Windows-style SHA-1 thumbprint.
func (i *Interceptor) thumbprint() string {
	sum := sha1.Sum(i.cert.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// ServerConfig returns the TLS server configuration for one host. It forces
// HTTP/1.1 so the proxy does not have to parse HTTP/2 frames.
func (i *Interceptor) ServerConfig(host string) (*tls.Config, error) {
	cert, err := i.leaf(host)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{*cert},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
	}, nil
}

func (i *Interceptor) leaf(host string) (*tls.Certificate, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, errors.New("interceptor needs a host")
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if cached := i.leaves[host]; cached != nil && cached.Leaf != nil &&
		time.Now().Before(cached.Leaf.NotAfter.Add(-mitmRenewBefore)) {
		return cached, nil
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(mitmLeafTTL),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, i.cert, &key.PublicKey, i.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	cert := &tls.Certificate{
		Certificate: [][]byte{der, i.cert.Raw},
		PrivateKey:  key,
		Leaf:        leaf,
	}
	i.leaves[host] = cert
	return cert, nil
}

// Install adds the CA to the machine root store. It needs an elevated
// process. Browsers that use the Windows store (Chrome, Edge, Brave) trust it
// after a restart; Firefox needs its own setting.
func (i *Interceptor) Install() error {
	switch runtime.GOOS {
	case "windows":
		return i.installWindows()
	case "linux":
		return i.installLinux()
	default:
		return errors.New("TLS interception is not supported on this platform")
	}
}

func (i *Interceptor) installWindows() error {
	path := filepath.Join(i.dir, mitmCAPEM)
	if err := os.WriteFile(path, i.caPEM, 0644); err != nil {
		return err
	}
	out, err := exec.Command("certutil", "-addstore", "Root", path).CombinedOutput()
	if err != nil {
		return fmt.Errorf("certutil -addstore: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

var linuxAnchorDirs = []string{
	"/etc/ca-certificates/trust-source/anchors",
	"/usr/local/share/ca-certificates",
	"/etc/pki/ca-trust/source/anchors",
}

// installLinux adds the CA to the system trust store (p11-kit on Arch,
// ca-certificates elsewhere) and, when certutil is available, to the invoking
// user's NSS database, which Chromium reads.
func (i *Interceptor) installLinux() error {
	written := ""
	for _, dir := range linuxAnchorDirs {
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, "egress-mitm.crt"), i.caPEM, 0644); err != nil {
			return err
		}
		written = dir
		break
	}
	if written == "" {
		return errors.New("no system CA anchor directory found")
	}
	switch written {
	case "/etc/ca-certificates/trust-source/anchors":
		_ = exec.Command("trust", "extract-compat").Run()
	case "/usr/local/share/ca-certificates":
		_ = exec.Command("update-ca-certificates").Run()
	case "/etc/pki/ca-trust/source/anchors":
		_ = exec.Command("update-ca-trust", "extract").Run()
	}
	if err := i.installNSS(); err != nil {
		return fmt.Errorf("system anchor installed, but the browser NSS step failed: %w", err)
	}
	return nil
}

func (i *Interceptor) installNSS() error {
	certutil, err := exec.LookPath("certutil")
	if err != nil {
		// The system anchor is enough for browsers that use the system store.
		return nil
	}
	home := ""
	if user := strings.TrimSpace(os.Getenv("SUDO_USER")); user != "" && user != "root" {
		if info, err := os.Stat(filepath.Join("/home", user)); err == nil && info.IsDir() {
			home = filepath.Join("/home", user)
		}
	}
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	if home == "" {
		return errors.New("no home directory for the NSS database")
	}
	nss := filepath.Join(home, ".pki", "nssdb")
	if err := os.MkdirAll(nss, 0700); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(nss, "cert9.db")); err != nil {
		_ = exec.Command(certutil, "-N", "--empty-password", "-d", "sql:"+nss).Run()
	}
	pemPath := filepath.Join(i.dir, mitmCAPEM)
	if err := os.WriteFile(pemPath, i.caPEM, 0644); err != nil {
		return err
	}
	out, err := exec.Command(certutil, "-d", "sql:"+nss, "-A", "-t", "C,,", "-n", "egress interception", "-i", pemPath).CombinedOutput()
	if err != nil {
		return fmt.Errorf("certutil: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Trusted reports whether the CA is already in the platform trust store. It is
// best-effort: a failure only means the operator should install it again.
func (i *Interceptor) Trusted() bool {
	switch runtime.GOOS {
	case "windows":
		return i.trustedWindows()
	case "linux":
		return i.trustedLinux()
	default:
		return false
	}
}

func (i *Interceptor) trustedWindows() bool {
	thumb := i.thumbprint()
	out, err := exec.Command("certutil", "-store", "Root", thumb).CombinedOutput()
	if err != nil {
		return false
	}
	return strings.Contains(strings.ToUpper(string(out)), thumb)
}

func (i *Interceptor) trustedLinux() bool {
	for _, dir := range linuxAnchorDirs {
		data, err := os.ReadFile(filepath.Join(dir, "egress-mitm.crt"))
		if err == nil && bytes.Equal(data, i.caPEM) {
			return true
		}
	}
	return false
}
