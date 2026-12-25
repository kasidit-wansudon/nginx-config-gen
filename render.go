package nginxgen

import (
	"embed"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"text/template"
)

//go:embed templates
var templateFiles embed.FS

var templates = func() map[string]*template.Template {
	funcs := template.FuncMap{"quote": quote, "burst": burst}
	out := map[string]*template.Template{}
	for _, kind := range []string{"proxy", "php", "static"} {
		out[kind] = template.Must(template.New("site.conf.tmpl").Funcs(funcs).
			ParseFS(templateFiles, "templates/site.conf.tmpl", "templates/"+kind+".conf.tmpl"))
	}
	return out
}()

// quote writes an nginx string. nginx has no way to write a literal dollar
// sign, so $name in a header value is an nginx variable.
func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// burst allows a page to load its parts at once. Without any burst nginx
// refuses the second of two requests that arrive together.
func burst(r *RateLimit) string {
	n := 20
	if r.Burst != nil {
		n = *r.Burst
	}
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(" burst=%d nodelay", n)
}

type header struct{ Name, Value string }

// view is what the templates see.
type view struct {
	Source, Names       string
	Site                Site
	Headers             []header
	Gzip                bool
	IPv6                bool
	HTTPPort            int
	Listen              []string // of the block that serves the site
	HTTP2On             bool
	TLS                 bool
	Cert, Key, ACMERoot string
	Bootstrap           bool // answer only the ACME challenge
	HTTPSUpstream       bool
	PHPAddress          string
}

// options change what is rendered for a test run or a first installation.
type options struct {
	httpPort, httpsPort int
	cert, key           string // stand-ins for all certificates
	bootstrap           func(Site) bool
}

// Render returns the content of every file, keyed by file name.
func (c *Config) Render() (map[string]string, error) {
	return c.render(options{httpPort: 80, httpsPort: 443})
}

func (c *Config) render(o options) (map[string]string, error) {
	files := make(map[string]string, len(c.Sites))
	for _, s := range c.Sites {
		v := view{
			Source:        c.source,
			Names:         strings.Join(append([]string{s.Domain}, s.Aliases...), " "),
			Site:          s,
			Gzip:          s.Gzip == nil || *s.Gzip,
			IPv6:          c.IPv6,
			HTTPPort:      o.httpPort,
			TLS:           s.SSL != nil,
			HTTPSUpstream: strings.HasPrefix(s.Upstream, "https:"),
			PHPAddress:    s.PHPSocket,
		}
		if strings.HasPrefix(s.PHPSocket, "/") {
			v.PHPAddress = quote("unix:" + s.PHPSocket)
		}
		for _, name := range slices.Sorted(maps.Keys(s.Headers)) {
			v.Headers = append(v.Headers, header{name, s.Headers[name]})
		}
		port, suffix := o.httpPort, ""
		if v.TLS {
			port, suffix = o.httpsPort, " ssl"
			if v.HTTP2On = c.hasHTTP2Directive(); !v.HTTP2On {
				suffix += " http2"
			}
			v.Cert, v.Key = c.certificate(s)
			if s.SSL.Provider == "letsencrypt" {
				v.ACMERoot = c.ACMERoot
			}
			if o.cert != "" {
				v.Cert, v.Key = o.cert, o.key
			}
			v.Bootstrap = o.bootstrap != nil && o.bootstrap(s)
		}
		v.Listen = []string{fmt.Sprintf("%d%s", port, suffix)}
		if c.IPv6 {
			v.Listen = append(v.Listen, fmt.Sprintf("[::]:%d%s", port, suffix))
		}
		var b strings.Builder
		if err := templates[s.Type].Execute(&b, v); err != nil {
			return nil, err
		}
		files[fileName(s)] = b.String()
	}
	return files, nil
}

func fileName(s Site) string {
	return strings.Replace(s.Domain, "*", "_wildcard", 1) + ".conf"
}

func (c *Config) certificate(s Site) (cert, key string) {
	if s.SSL.Provider == "letsencrypt" {
		dir := path.Join(c.LetsEncryptDir, s.Domain)
		return dir + "/fullchain.pem", dir + "/privkey.pem"
	}
	return s.SSL.Cert, s.SSL.Key
}

// hasHTTP2Directive: "http2 on" came with nginx 1.25.1, which at the same time
// started to warn about "listen 443 ssl http2".
func (c *Config) hasHTTP2Directive() bool {
	if c.NginxVersion == "" {
		return true
	}
	var major, minor, patch int
	fmt.Sscanf(c.NginxVersion, "%d.%d.%d", &major, &minor, &patch)
	return slices.Compare([]int{major, minor, patch}, []int{1, 25, 1}) >= 0
}
