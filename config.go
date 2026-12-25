// Package nginxgen turns a short YAML description of web sites into nginx
// server blocks, checks them with nginx itself and installs them.
package nginxgen

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/goccy/go-yaml"
)

// Config is the content of sites.yaml.
type Config struct {
	NginxVersion   string `yaml:"nginx_version"`   // version of the target; default: current syntax
	IPv6           bool   `yaml:"ipv6"`            // also listen on [::]
	LetsEncryptDir string `yaml:"letsencrypt_dir"` // default /etc/letsencrypt/live
	ACMERoot       string `yaml:"acme_root"`       // webroot for certbot, default /var/www/letsencrypt
	Sites          []Site `yaml:"sites"`

	source string // file name, written into every generated file
}

// Site is one virtual host.
type Site struct {
	Domain      string            `yaml:"domain"`
	Aliases     []string          `yaml:"aliases"`
	Type        string            `yaml:"type"`       // proxy, php or static
	Upstream    string            `yaml:"upstream"`   // proxy
	Root        string            `yaml:"root"`       // php, static
	PHPSocket   string            `yaml:"php_socket"` // php: socket path or host:port
	CacheMaxAge string            `yaml:"cache_max_age"`
	MaxBodySize string            `yaml:"max_body_size"`
	Gzip        *bool             `yaml:"gzip"`
	Headers     map[string]string `yaml:"headers"`
	RateLimit   *RateLimit        `yaml:"rate_limit"`
	SSL         *SSL              `yaml:"ssl"`
}

// RateLimit is a limit per client address.
type RateLimit struct {
	Zone  string `yaml:"zone"`
	Rate  string `yaml:"rate"`
	Burst *int   `yaml:"burst"`
}

// SSL is either provider: letsencrypt with an email, or cert and key.
type SSL struct {
	Provider string `yaml:"provider"`
	Email    string `yaml:"email"`
	Cert     string `yaml:"cert"`
	Key      string `yaml:"key"`
}

// Load reads and checks a configuration file. Unknown keys are errors, because
// a misspelled rate_limit must not silently mean "no limit".
func Load(file string) (*Config, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	c := &Config{}
	documents := yaml.NewDecoder(f, yaml.Strict())
	if err := documents.Decode(c); err != nil && !errors.Is(err, io.EOF) { // an empty file has no sites
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if err := documents.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: only one YAML document is allowed, there is something after ---", file)
	}
	c.source = oneLine(filepath.Base(file))
	c.LetsEncryptDir = cmp.Or(c.LetsEncryptDir, "/etc/letsencrypt/live")
	c.ACMERoot = cmp.Or(c.ACMERoot, "/var/www/letsencrypt")
	if err := c.check(); err != nil {
		return nil, fmt.Errorf("%s:\n%w", file, err)
	}
	return c, nil
}

var (
	hostName   = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	duration   = regexp.MustCompile(`^[0-9]+[smhdwMy]$`)
	size       = regexp.MustCompile(`^[0-9]+[kKmMgG]?$`)
	rate       = regexp.MustCompile(`^[1-9][0-9]*r/[sm]$`)
	zone       = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	headerName = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	email      = regexp.MustCompile(`^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+$`)
	urlChars   = regexp.MustCompile(`^[A-Za-z0-9._~:/\[\]-]+$`)
	version    = regexp.MustCompile(`^[0-9]+\.[0-9]+(\.[0-9]+)?$`)
)

// check reports every problem at once, not only the first one.
func (c *Config) check() error {
	var problems []error
	report := func(where, format string, args ...any) {
		problems = append(problems, fmt.Errorf("  %s: %s", where, fmt.Sprintf(format, args...)))
	}
	if len(c.Sites) == 0 {
		report("sites", "is empty")
	}
	if c.NginxVersion != "" && !version.MatchString(c.NginxVersion) {
		report("nginx_version", "%q is not a version like 1.24.0", c.NginxVersion)
	}
	for key, p := range map[string]string{"letsencrypt_dir": c.LetsEncryptDir, "acme_root": c.ACMERoot} {
		if msg := badPath(p); msg != "" {
			report(key, "%s", msg)
		}
	}
	names := map[string]string{} // server name → site; nginx ignores the second one with a mere warning
	zones := map[string]string{}
	for i := range c.Sites {
		s := &c.Sites[i]
		where := s.Domain
		if where == "" {
			where = fmt.Sprintf("site %d", i+1)
		}
		for _, name := range append([]string{s.Domain}, s.Aliases...) {
			if !hostName.MatchString(name) || len(name) > 253 {
				report(where, "%q is not a host name in lower case", name)
			} else if other, taken := names[name]; taken {
				report(where, "the name %s is already used by %s", name, other)
			}
			names[name] = where
		}
		s.check(func(format string, args ...any) { report(where, format, args...) })
		if r := s.RateLimit; r != nil {
			if other, taken := zones[r.Zone]; taken {
				report(where, "the rate_limit zone %s is already used by %s", r.Zone, other)
			}
			zones[r.Zone] = where
		}
	}
	return errors.Join(problems...)
}

func (s *Site) check(report func(format string, args ...any)) {
	path := func(key, value string) {
		if msg := badPath(value); msg != "" {
			report("%s %s", key, msg)
		}
	}
	unused := func(key string, set bool) {
		if set {
			report("%s has no effect on a site of type %s", key, s.Type)
		}
	}
	switch s.Type {
	case "proxy":
		if err := s.checkUpstream(); err != nil {
			report("upstream %v", err)
		}
		unused("root", s.Root != "")
		unused("php_socket", s.PHPSocket != "")
		unused("cache_max_age", s.CacheMaxAge != "")
	case "php":
		path("root", s.Root)
		if strings.HasPrefix(s.PHPSocket, "/") {
			path("php_socket", s.PHPSocket)
		} else if u, err := url.Parse("tcp://" + s.PHPSocket); err != nil || u.Port() == "" || u.Host != s.PHPSocket || !urlChars.MatchString(s.PHPSocket) {
			report("php_socket must be an absolute path or host:port, not %q", s.PHPSocket)
		}
		unused("upstream", s.Upstream != "")
		unused("cache_max_age", s.CacheMaxAge != "")
	case "static":
		path("root", s.Root)
		if s.CacheMaxAge != "" && !duration.MatchString(s.CacheMaxAge) {
			report("cache_max_age %q is not a time like 30d, 12h or 10m", s.CacheMaxAge)
		}
		unused("upstream", s.Upstream != "")
		unused("php_socket", s.PHPSocket != "")
	default:
		report("type must be proxy, php or static, not %q", s.Type)
	}
	if s.MaxBodySize != "" && !size.MatchString(s.MaxBodySize) {
		report("max_body_size %q is not a size like 20m", s.MaxBodySize)
	}
	seen := map[string]bool{}
	for name, value := range s.Headers {
		if !headerName.MatchString(name) {
			report("%q is not a header name", name)
		}
		if seen[strings.ToLower(name)] {
			report("header %s is set twice", name)
		}
		seen[strings.ToLower(name)] = true
		if value == "" || value != oneLine(value) {
			report("header %s needs a value on one line", name)
		}
	}
	if r := s.RateLimit; r != nil {
		if !zone.MatchString(r.Zone) {
			report("rate_limit needs a zone of letters, digits and _, not %q", r.Zone)
		}
		if !rate.MatchString(r.Rate) {
			report("rate_limit rate %q is not like 100r/m or 10r/s", r.Rate)
		}
		if r.Burst != nil && *r.Burst < 0 {
			report("rate_limit burst cannot be negative")
		}
	}
	s.checkSSL(report, path)
}

func (s *Site) checkSSL(report func(string, ...any), path func(key, value string)) {
	switch {
	case s.SSL == nil:
	case s.SSL.Provider == "letsencrypt":
		if !email.MatchString(s.SSL.Email) {
			report("ssl: letsencrypt needs an email, not %q", s.SSL.Email)
		}
		if s.SSL.Cert != "" || s.SSL.Key != "" {
			report("ssl: use either provider or cert and key")
		}
		if slices.ContainsFunc(append([]string{s.Domain}, s.Aliases...), func(n string) bool { return strings.HasPrefix(n, "*.") }) {
			report("ssl: a wildcard name cannot be verified over HTTP; get the certificate by DNS and name it with cert and key")
		}
	case s.SSL.Provider != "":
		report("ssl: provider must be letsencrypt, not %q", s.SSL.Provider)
	default:
		path("ssl cert", s.SSL.Cert)
		path("ssl key", s.SSL.Key)
	}
}

// checkUpstream also brings the URL into the form proxy_pass needs: with a path,
// "location /" replaces the leading slash, so http://app/v1 would turn /users
// into /v1users unless it ends in a slash.
func (s *Site) checkUpstream() error {
	u, err := url.Parse(s.Upstream)
	switch {
	case s.Upstream == "":
		return errors.New("is missing")
	case !urlChars.MatchString(s.Upstream), err != nil:
		return fmt.Errorf("%q is not a plain URL", s.Upstream)
	case u.Scheme != "http" && u.Scheme != "https", u.Host == "", strings.HasPrefix(u.Host, ":"):
		return fmt.Errorf("%q must look like http://127.0.0.1:8080", s.Upstream)
	case strings.HasPrefix(u.Host, "unix:"):
		if u.Host != "unix:" || strings.Contains(u.Path, ":") || badPath(u.Path) != "" {
			return fmt.Errorf("%q must look like http://unix:/run/app.sock", s.Upstream)
		}
		return nil
	}
	if u.Port() != "" {
		if n, err := strconv.Atoi(u.Port()); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("%q has no valid port", s.Upstream)
		}
	}
	if strings.Trim(u.Path, "/") == "" {
		s.Upstream = u.Scheme + "://" + u.Host // a lone slash would make nginx decode %2F
	} else {
		s.Upstream = strings.TrimRight(s.Upstream, "/") + "/"
	}
	return nil
}

func badPath(p string) string {
	switch {
	case p == "":
		return "is missing"
	case !path.IsAbs(p):
		return fmt.Sprintf("%q is not an absolute path", p)
	case strings.Contains(p, "$") || p != oneLine(p):
		return fmt.Sprintf("%q holds a character nginx cannot take in a path", p)
	}
	return ""
}

// oneLine replaces control characters.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}
