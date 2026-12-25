package nginxgen

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Nginx runs the nginx binary.
type Nginx struct {
	Binary   string    // name or path
	Conf     string    // main configuration file; empty for the compiled-in one
	Warnings io.Writer // where [warn] lines go, may be nil
}

func (n Nginx) run(ctx context.Context, args ...string) error {
	if n.Conf != "" {
		args = append([]string{"-c", n.Conf}, args...)
	}
	out, err := exec.CommandContext(ctx, n.Binary, args...).CombinedOutput()
	if errors.Is(err, exec.ErrNotFound) {
		return fmt.Errorf("cannot find %s; name it with --nginx", n.Binary)
	}
	if err == nil {
		for line := range strings.Lines(string(out)) {
			// For example "conflicting server name": the site would never answer.
			if n.Warnings != nil && strings.Contains(line, "[warn]") {
				fmt.Fprint(n.Warnings, line)
			}
		}
		return nil
	}
	text := strings.TrimSpace(string(out))
	if strings.Contains(text, `unknown directive "http2"`) {
		text += "\nThis nginx is older than 1.25.1: put nginx_version (see nginx -v) into the YAML file."
	}
	return fmt.Errorf("nginx %s: %w\n%s", strings.Join(args, " "), err, text)
}

// Test runs nginx -t on the generated files in a temporary directory. It needs
// no root rights and none of the certificates: ports are moved out of the
// privileged range and a throwaway certificate stands in.
func (c *Config) Test(ctx context.Context, n Nginx) error {
	dir, err := os.MkdirTemp("", "nginx-gen-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	o := options{httpPort: 18080, httpsPort: 18443, cert: filepath.Join(dir, "cert.pem"), key: filepath.Join(dir, "key.pem")}
	if err := selfSigned(o.cert, o.key); err != nil {
		return err
	}
	files, err := c.render(o)
	if err != nil {
		return err
	}
	var main strings.Builder
	main.WriteString("error_log stderr;\npid nginx.pid;\nevents {}\nhttp {\n    access_log off;\n")
	for _, kind := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		fmt.Fprintf(&main, "    %s_temp_path tmp_%s;\n", kind, kind)
	}
	main.WriteString("    include sites/*.conf;\n}\n")
	// fastcgi_params is looked up next to the main file.
	extra := map[string]string{"nginx.conf": main.String(), "fastcgi_params": ""}
	if err := os.Mkdir(filepath.Join(dir, "sites"), 0o700); err != nil {
		return err
	}
	for name, text := range files {
		extra[filepath.Join("sites", name)] = text
	}
	for name, text := range extra {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			return err
		}
	}
	n.Conf = filepath.Join(dir, "nginx.conf")
	return n.run(ctx, "-t", "-p", dir)
}

func selfSigned(certFile, keyFile string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	for file, block := range map[string]*pem.Block{certFile: {Type: "CERTIFICATE", Bytes: cert}, keyFile: {Type: "PRIVATE KEY", Bytes: private}} {
		var b bytes.Buffer
		if err := pem.Encode(&b, block); err != nil {
			return err
		}
		if err := os.WriteFile(file, b.Bytes(), 0o600); err != nil {
			return err
		}
	}
	return nil
}
