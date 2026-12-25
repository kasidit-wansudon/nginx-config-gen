package nginxgen

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func load(t *testing.T, text string) (*Config, error) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "sites.yaml")
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(file)
}

func mustLoad(t *testing.T, text string) *Config {
	t.Helper()
	c, err := load(t, text)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// site returns a configuration with one valid proxy plus the given lines.
func site(lines ...string) string {
	return "sites:\n  - domain: a.example.com\n    type: proxy\n    upstream: http://127.0.0.1:8080\n    " + strings.Join(lines, "\n    ") + "\n"
}

func TestMistakesAreNamed(t *testing.T) {
	static := "sites:\n  - {domain: a.example.com, type: static, root: /srv/a"
	for name, tc := range map[string]struct{ yaml, want string }{
		"empty file":             {"", "sites: is empty"},
		"misspelled key":         {site("rate_limits: {zone: a, rate: 1r/s}"), "rate_limits"},
		"second document":        {site() + "---\n" + site(), "only one YAML document"},
		"key set twice":          {site("type: php"), "type"},
		"unknown type":           {"sites:\n  - {domain: a.example.com, type: node}", "type must be"},
		"no domain":              {"sites:\n  - {type: static, root: /srv}", "site 1:"},
		"domain with directive":  {"sites:\n  - {domain: \"a.com; include /etc/passwd\", type: static, root: /srv}", "not a host name"},
		"domain with a path":     {"sites:\n  - {domain: ../../etc/x, type: static, root: /srv}", "not a host name"},
		"same domain twice":      {static + "}\n  - {domain: a.example.com, type: static, root: /srv/b}", "already used by a.example.com"},
		"alias of another site":  {static + "}\n  - {domain: b.example.com, aliases: [a.example.com], type: static, root: /srv/b}", "already used by a.example.com"},
		"same zone twice":        {static + ", rate_limit: {zone: z, rate: 1r/s}}\n  - {domain: b.example.com, type: static, root: /srv/b, rate_limit: {zone: z, rate: 1r/s}}", "zone z is already used"},
		"relative root":          {"sites:\n  - {domain: a.example.com, type: static, root: srv}", "not an absolute path"},
		"variable in root":       {"sites:\n  - {domain: a.example.com, type: static, root: /srv/$host}", "cannot take in a path"},
		"option of another type": {static + ", upstream: \"http://b\"}", "no effect on a site of type static"},
		"upstream breaks out":    {strings.Replace(site(), "8080", "8080;}", 1), "not a plain URL"},
		"upstream variable":      {strings.Replace(site(), "127.0.0.1:8080", "$http_host", 1), "not a plain URL"},
		"upstream port":          {strings.Replace(site(), "8080", "80800", 1), "no valid port"},
		"upstream scheme":        {strings.Replace(site(), "http:", "ftp:", 1), "must look like"},
		"rate":                   {site("rate_limit: {zone: z, rate: 100/m}"), "not like 100r/m"},
		"header with line break": {site(`headers: {X-A: "b\nadd_header X-B c"}`), "one line"},
		"header twice":           {site(`headers: {X-A: b, x-a: c}`), "set twice"},
		"size":                   {site("max_body_size: 20 MB"), "not a size"},
		"half a certificate":     {site("ssl: {cert: /etc/a.crt}"), "ssl key is missing"},
		"no email":               {site("ssl: {provider: letsencrypt}"), "needs an email"},
		"email as shell code":    {site("ssl: {provider: letsencrypt, email: \"a@b.c;reboot\"}"), "needs an email"},
		"both kinds of ssl":      {site("ssl: {provider: letsencrypt, email: a@b.c, cert: /x, key: /y}"), "either"},
		"wildcard over http":     {strings.Replace(site("ssl: {provider: letsencrypt, email: a@b.c}"), "a.example.com", `"*.example.com"`, 1), "wildcard"},
		"php address":            {"sites:\n  - {domain: a.example.com, type: php, root: /srv, php_socket: php-fpm.sock}", "host:port"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := load(t, tc.yaml)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want something with %q", err, tc.want)
			}
		})
	}
}

func TestAllMistakesAtOnce(t *testing.T) {
	_, err := load(t, "sites:\n  - {domain: A.example.com, type: static, root: srv, cache_max_age: forever}")
	for _, want := range []string{"host name", "absolute path", "not a time"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q is missing in: %v", want, err)
		}
	}
}

func TestFileNamesAndAddresses(t *testing.T) {
	c := mustLoad(t, `
ipv6: true
acme_root: /srv/bob's
sites:
  - {domain: "*.example.com", type: static, root: /srv, ssl: {cert: /a, key: /b}}
  - {domain: a.example.org, type: proxy, upstream: "http://unixhost:80", ssl: {provider: letsencrypt, email: a@b.co}}
`)
	files, err := c.Render()
	if err != nil {
		t.Fatal(err)
	}
	conf := files["_wildcard.example.com.conf"] // a * in the name would be read as a pattern
	for _, want := range []string{"listen [::]:80;", "listen [::]:443 ssl;", "server_name *.example.com;"} {
		if !strings.Contains(conf, want) {
			t.Errorf("%q is missing in:\n%s", want, conf)
		}
	}
	if got := c.Certbot(c.Sites[1]); !strings.HasPrefix(got, `mkdir -p '/srv/bob'\''s' && certbot certonly --webroot -w '/srv/bob'\''s' `) {
		t.Errorf("not safe to paste into a shell: %s", got)
	}
}

func TestHTTP2SyntaxFollowsTheVersion(t *testing.T) {
	for version, modern := range map[string]bool{"": true, "1.24.0": false, "1.25.0": false, "1.25.1": true, "1.26": true, "2.0": true} {
		text := site("ssl: {cert: /a, key: /b}")
		if version != "" {
			text = "nginx_version: \"" + version + "\"\n" + text
		}
		files, err := mustLoad(t, text).Render()
		if err != nil {
			t.Fatal(err)
		}
		conf := files["a.example.com.conf"]
		if strings.Contains(conf, "http2 on;") != modern || strings.Contains(conf, "ssl http2;") == modern {
			t.Errorf("nginx %q, modern = %v:\n%s", version, modern, conf)
		}
	}
}
