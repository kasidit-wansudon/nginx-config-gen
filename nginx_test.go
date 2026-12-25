package nginxgen

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/fcgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// server is a real nginx with the rendered configuration, on free ports.
type server struct {
	t         *testing.T
	dir       string // prefix; generated files are in dir/sites
	nginx     Nginx
	options   options
	client    *http.Client
	httpPort  int
	httpsPort int
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func start(t *testing.T, c *Config) *server {
	t.Helper()
	binary, err := exec.LookPath("nginx")
	if err != nil {
		t.Skip("nginx is not installed")
	}
	dir := t.TempDir()
	// The workers of an nginx started by root run as another user.
	for d := dir; len(d) > len(os.TempDir()); d = filepath.Dir(d) {
		_ = os.Chmod(d, 0o755)
	}
	s := &server{t: t, dir: dir, httpPort: freePort(t), httpsPort: freePort(t)}
	s.nginx = Nginx{Binary: binary, Conf: filepath.Join(dir, "nginx.conf")}
	s.options = options{httpPort: s.httpPort, httpsPort: s.httpsPort, cert: filepath.Join(dir, "cert.pem"), key: filepath.Join(dir, "key.pem")}
	if err := selfSigned(s.options.cert, s.options.key); err != nil {
		t.Fatal(err)
	}
	conf := "error_log " + dir + "/error.log;\npid " + dir + "/nginx.pid;\nevents {}\nhttp {\naccess_log off;\ntypes { text/html html; text/css css; }\n"
	for _, kind := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		conf += kind + "_temp_path " + dir + "/tmp_" + kind + ";\n"
	}
	s.write("nginx.conf", conf+"include sites/*.conf;\n}\n")
	// The part of the distributed file that matters here.
	s.write("fastcgi_params", "fastcgi_param QUERY_STRING $query_string;\nfastcgi_param REQUEST_METHOD $request_method;\nfastcgi_param REQUEST_URI $request_uri;\nfastcgi_param SERVER_PROTOCOL $server_protocol;\nfastcgi_param DOCUMENT_ROOT $document_root;\nfastcgi_param SCRIPT_NAME $fastcgi_script_name;\n")
	if err := Write(s.plan(c)); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary, "-c", s.nginx.Conf, "-g", "daemon off;")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		_ = cmd.Wait()
	})
	s.client = &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			TLSClientConfig:    &tls.Config{InsecureSkipVerify: true},
			DisableCompression: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				port := s.httpPort
				if strings.HasSuffix(addr, ":443") {
					port = s.httpsPort
				}
				return new(net.Dialer).DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", port))
			},
		},
	}
	for range 200 {
		if conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", s.httpPort)); err == nil {
			conn.Close()
			return s
		}
		time.Sleep(50 * time.Millisecond)
	}
	log, _ := os.ReadFile(filepath.Join(dir, "error.log"))
	t.Fatalf("nginx did not start: %s", log)
	return nil
}

func (s *server) write(name, text string) {
	s.t.Helper()
	file := filepath.Join(s.dir, name)
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		s.t.Fatal(err)
	}
}

func (s *server) plan(c *Config) []Change {
	s.t.Helper()
	files, err := c.render(s.options)
	if err != nil {
		s.t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(s.dir, "sites"), 0o755); err != nil {
		s.t.Fatal(err)
	}
	changes, err := c.Plan(filepath.Join(s.dir, "sites"), files)
	if err != nil {
		s.t.Fatal(err)
	}
	return changes
}

func (s *server) get(url string, headers ...string) (*http.Response, string) {
	s.t.Helper()
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		s.t.Fatal(err)
	}
	for i := 0; i < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	res, err := s.client.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		s.t.Fatal(err)
	}
	return res, string(body)
}

func (s *server) status(url string, want int) {
	s.t.Helper()
	if res, body := s.get(url); res.StatusCode != want {
		s.t.Errorf("%s: status %d, want %d (%.100s)", url, res.StatusCode, want, body)
	}
}

func TestProxy(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		fmt.Fprintf(w, "%s %s %s %s", r.RequestURI, r.Host, r.Header.Get("X-Forwarded-Proto"), r.Header.Get("X-Real-Ip"))
	}))
	defer app.Close()
	s := start(t, mustLoad(t, `
sites:
  - domain: a.example.com
    aliases: [www.a.example.com]
    type: proxy
    upstream: `+app.URL+`
    ssl: {provider: letsencrypt, email: a@example.com}
    headers:
      X-Frame-Options: DENY
      Content-Security-Policy: default-src 'self'; script-src "x" \n }\
  - domain: v1.example.com
    type: proxy
    upstream: `+app.URL+`/v1
`))
	res, _ := s.get("http://www.a.example.com/x?y=1")
	if got := res.Header.Get("Location"); res.StatusCode != 301 || got != "https://www.a.example.com/x?y=1" {
		t.Errorf("redirect: %d %s", res.StatusCode, got)
	}
	// %2F must reach the application as it was sent.
	res, body := s.get("https://a.example.com/files/a%2Fb?q=1", "X-Forwarded-Proto", "http")
	if body != "/files/a%2Fb?q=1 a.example.com https 127.0.0.1" {
		t.Errorf("the application saw %q", body)
	}
	if got := res.Header.Values("X-Frame-Options"); len(got) != 1 || got[0] != "DENY" {
		t.Errorf("X-Frame-Options = %q, want only the configured one", got)
	}
	if got := res.Header.Get("Content-Security-Policy"); got != `default-src 'self'; script-src "x" \n }\` {
		t.Errorf("header value arrived as %q", got)
	}
	if _, body = s.get("http://v1.example.com/users"); !strings.HasPrefix(body, "/v1/users ") {
		t.Errorf("upstream with a path: the application saw %q", body)
	}
}

func TestProxyToHTTPS(t *testing.T) {
	names := make(chan string, 1)
	app := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { names <- r.TLS.ServerName }))
	app.StartTLS()
	defer app.Close()
	upstream := strings.Replace(app.URL, "127.0.0.1", "localhost", 1)
	s := start(t, mustLoad(t, "sites:\n  - {domain: a.example.com, type: proxy, upstream: "+upstream+", max_body_size: 1k}\n"))
	res, _ := s.get("http://a.example.com/")
	if got := res.Header.Get("Server"); res.StatusCode != 200 || got != "nginx" {
		t.Fatalf("status %d, Server %q, want it without a version", res.StatusCode, got)
	}
	if name := <-names; name != "localhost" { // servers with many certificates need it
		t.Errorf("the upstream was asked for the name %q", name)
	}
	req, _ := http.NewRequest("POST", "http://a.example.com/", strings.NewReader(strings.Repeat("x", 1025)))
	if res, err := s.client.Do(req); err != nil || res.StatusCode != 413 {
		t.Errorf("a body over the limit: %v, %v", res, err)
	}
}

func TestRateLimit(t *testing.T) {
	s := start(t, mustLoad(t, `
sites:
  - {domain: a.example.com, type: static, root: /var/empty, rate_limit: {zone: a, rate: 1r/m, burst: 2}}
  - {domain: b.example.com, type: static, root: /var/empty, rate_limit: {zone: b, rate: 1r/m, burst: 0}}
`))
	for i, want := range []int{404, 404, 404, 429} { // one, plus a burst of two
		if res, _ := s.get("http://a.example.com/x"); res.StatusCode != want {
			t.Errorf("request %d: status %d, want %d", i+1, res.StatusCode, want)
		}
	}
	s.status("http://b.example.com/x", 404)
	s.status("http://b.example.com/x", 429)
}

func TestStatic(t *testing.T) {
	root := t.TempDir()
	s := start(t, mustLoad(t, "sites:\n  - {domain: a.example.com, type: static, root: "+root+"/www, cache_max_age: 30d, headers: {X-Test: yes!}}\n"))
	s.dir = root
	css := strings.Repeat("a { color: red }\n", 200)
	s.write("www/index.html", "home")
	s.write("www/app.css", css)
	s.write("www/.env", "SECRET=1")
	s.write("www/sub/.git/config", "secret")
	s.write("www/.well-known/security.txt", "contact")

	for url, want := range map[string]string{"/": "no-cache", "/index.html": "no-cache", "/app.css": "max-age=2592000"} {
		res, _ := s.get("http://a.example.com" + url)
		if got := res.Header.Get("Cache-Control"); res.StatusCode != 200 || got != want {
			t.Errorf("%s: %d, Cache-Control %q, want %q", url, res.StatusCode, got, want)
		}
		if res.Header.Get("X-Test") == "" {
			t.Errorf("%s: the configured header is missing", url)
		}
	}
	s.status("http://a.example.com/.env", 404)
	s.status("http://a.example.com/sub/.git/config", 404)
	s.status("http://a.example.com/.well-known/security.txt", 200)
	res, _ := s.get("http://a.example.com/nothing.css")
	if res.StatusCode != 404 || res.Header.Get("X-Test") == "" || strings.Contains(res.Header.Get("Cache-Control"), "max-age") {
		t.Errorf("missing file: %d %v", res.StatusCode, res.Header)
	}
	res, body := s.get("http://a.example.com/app.css", "Accept-Encoding", "gzip")
	unzip, err := gzip.NewReader(strings.NewReader(body))
	if err != nil {
		t.Fatalf("not compressed: %v", err)
	}
	if text, _ := io.ReadAll(unzip); string(text) != css || res.Header.Get("Vary") != "Accept-Encoding" {
		t.Errorf("gzip: Vary %q, %d bytes", res.Header.Get("Vary"), len(text))
	}
}

// PHP is played by a FastCGI server that answers with the script it was told to run.
func TestPHP(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "ngx") // socket paths are limited to about 100 bytes
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "php.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		_ = fcgi.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			env := fcgi.ProcessEnv(r)
			w.Header().Set("X-Frame-Options", "SAMEORIGIN")
			fmt.Fprintf(w, "%s|%s|%s", env["SCRIPT_FILENAME"], r.URL.RawQuery, r.Header.Get("Proxy"))
		}))
	}()
	s := start(t, mustLoad(t, "sites:\n  - {domain: a.example.com, type: php, root: "+dir+"/current/public, php_socket: "+socket+", headers: {X-Frame-Options: DENY}}\n"))
	s.dir = dir
	s.write("releases/7/public/index.php", "")
	s.write("releases/7/public/admin/tool.php", "")
	s.write("releases/7/public/upload.jpg", "<?php evil();")
	s.write("releases/7/public/.git/hook.php", "")
	if err := os.Symlink(filepath.Join(dir, "releases/7"), filepath.Join(dir, "current")); err != nil {
		t.Fatal(err)
	}

	release := dir + "/releases/7/public"
	for url, want := range map[string]string{
		"/":               release + "/index.php||",
		"/users/1?tab=a":  release + "/index.php|tab=a|",
		"/admin/tool.php": release + "/admin/tool.php||",
	} {
		if _, body := s.get("http://a.example.com"+url, "Proxy", "http://evil"); body != want {
			t.Errorf("%s ran %q, want %q", url, body, want)
		}
	}
	if res, _ := s.get("http://a.example.com/"); strings.Join(res.Header.Values("X-Frame-Options"), ",") != "DENY" {
		t.Errorf("X-Frame-Options = %q, want only the configured one", res.Header.Values("X-Frame-Options"))
	}
	s.status("http://a.example.com/upload.jpg/x.php", 404)
	s.status("http://a.example.com/none.php", 404)
	s.status("http://a.example.com/.git/hook.php", 404)
}

func TestFirstCertificate(t *testing.T) {
	work := t.TempDir()
	c := mustLoad(t, "letsencrypt_dir: "+work+"/live\nacme_root: "+work+"/acme\nsites:\n"+
		"  - {domain: a.example.com, aliases: [b.example.com], type: static, root: "+work+", ssl: {provider: letsencrypt, email: a@example.com}}\n")
	if !c.WaitingForCertificate(c.Sites[0]) {
		t.Fatal("there is no certificate yet")
	}
	binary := options{bootstrap: c.WaitingForCertificate}
	files, err := c.render(binary)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(files["a.example.com.conf"], "ssl_certificate") {
		t.Fatal("nginx would not start with a certificate that does not exist")
	}

	s := start(t, c)
	s.options.bootstrap = c.WaitingForCertificate
	if err := Apply(t.Context(), s.nginx, s.plan(c)); err != nil {
		t.Fatal(err)
	}
	token := &server{t: t, dir: work}
	token.write("acme/.well-known/acme-challenge/token", "answer")
	s.eventually("http://a.example.com/", 503)
	if _, body := s.get("http://b.example.com/.well-known/acme-challenge/token"); body != "answer" {
		t.Errorf("challenge: %q", body)
	}

	token.write("live/a.example.com/fullchain.pem", "now it exists")
	if os.Getuid() != 0 { // root sees everything
		live := filepath.Join(work, "live")
		if err := os.Chmod(live, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := c.RenderHere(); err == nil || !strings.Contains(err.Error(), "as root") {
			t.Errorf("a certificate directory that cannot be read: %v", err)
		}
		if err := os.Chmod(live, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := Apply(t.Context(), s.nginx, s.plan(c)); err != nil {
		t.Fatal(err)
	}
	s.eventually("http://a.example.com/", 301)
	if _, body := s.get("http://a.example.com/.well-known/acme-challenge/token"); body != "answer" {
		t.Errorf("challenge at the renewal: %q", body)
	}
	if got, want := c.Certbot(c.Sites[0]), "mkdir -p '"+work+"/acme' && certbot certonly --webroot -w '"+work+"/acme' --cert-name a.example.com -m a@example.com -d a.example.com -d b.example.com"; !strings.HasPrefix(got, want) {
		t.Errorf("certbot command\n got %s\nwant %s", got, want)
	}
}

// eventually waits for a reload, which nginx does in the background.
func (s *server) eventually(url string, want int) {
	s.t.Helper()
	for range 100 {
		s.client.CloseIdleConnections()
		if res, _ := s.get(url); res.StatusCode == want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	s.status(url, want)
}

func TestApplyPutsEverythingBack(t *testing.T) {
	good := "sites:\n  - {domain: a.example.com, type: static, root: /var/empty}\n  - {domain: old.example.com, type: static, root: /var/empty}\n"
	s := start(t, mustLoad(t, good))
	sites := filepath.Join(s.dir, "sites")
	before := snapshot(t, sites)

	// Passes every check of ours; only nginx finds out that the name does not resolve.
	bad := mustLoad(t, "sites:\n  - {domain: a.example.com, type: proxy, upstream: http://nowhere.invalid}\n  - {domain: new.example.com, type: static, root: /var/empty}\n")
	changes := s.plan(bad)
	if len(changes) != 3 {
		t.Fatalf("planned %v, want one update, one new and one removed file", changes)
	}
	err := Apply(t.Context(), s.nginx, changes)
	if err == nil || !strings.Contains(err.Error(), "back in place") || !strings.Contains(err.Error(), "nowhere.invalid") {
		t.Errorf("error: %v", err)
	}
	if after := snapshot(t, sites); after != before {
		t.Errorf("before\n%s\nafter\n%s", before, after)
	}

	s.write("sites/zz-by-hand.conf", "oops;")
	err = Apply(t.Context(), s.nginx, s.plan(mustLoad(t, good+"  - {domain: c.example.com, type: static, root: /var/empty}\n")))
	if err == nil || !strings.Contains(err.Error(), "had already refused") {
		t.Errorf("somebody else's mistake: %v", err)
	}
	if after := snapshot(t, sites); strings.Contains(after, "c.example.com") {
		t.Errorf("a file of the refused configuration stays:\n%s", after)
	}
	if err := os.Remove(filepath.Join(sites, "zz-by-hand.conf")); err != nil {
		t.Fatal(err)
	}

	// A site that nginx refuses today can be repaired with apply.
	if err := Write(s.plan(bad)); err != nil {
		t.Fatal(err)
	}
	if err := Apply(t.Context(), s.nginx, s.plan(mustLoad(t, good))); err != nil {
		t.Errorf("the repair was refused: %v", err)
	}
	if after := snapshot(t, sites); after != before {
		t.Errorf("before\n%s\nafter the repair\n%s", before, after)
	}
}

func TestWhatNginxSaysIsPassedOn(t *testing.T) {
	fake := filepath.Join(t.TempDir(), "nginx")
	for answer, want := range map[string]string{
		"echo 'nginx: [warn] conflicting server name'; echo noise": "nginx: [warn] conflicting server name\n",
		`echo 'unknown directive "http2"'; exit 1`:                 "older than 1.25.1",
	} {
		if err := os.WriteFile(fake, []byte("#!/bin/sh\n"+answer+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		var warnings strings.Builder
		err := mustLoad(t, site()).Test(t.Context(), Nginx{Binary: fake, Warnings: &warnings})
		if got := warnings.String(); got != want && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: warnings %q, error %v", answer, got, err)
		}
	}
}

func snapshot(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	for _, e := range entries {
		text, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&out, "== %s\n%s", e.Name(), text)
	}
	return out.String()
}

func TestSandbox(t *testing.T) {
	binary, err := exec.LookPath("nginx")
	if err != nil {
		t.Skip("nginx is not installed")
	}
	c, err := Load("examples/sites.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Test(t.Context(), Nginx{Binary: binary}); err != nil {
		t.Errorf("the example: %v", err)
	}
	c = mustLoad(t, site(`headers: {X-A: "$no_such_variable"}`))
	if err := c.Test(t.Context(), Nginx{Binary: binary}); err == nil || !strings.Contains(err.Error(), "no_such_variable") {
		t.Errorf("unknown variable: %v", err)
	}
	if err := c.Test(t.Context(), Nginx{Binary: "no-such-nginx"}); err == nil || !strings.Contains(err.Error(), "--nginx") {
		t.Errorf("missing binary: %v", err)
	}
}
