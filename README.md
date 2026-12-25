# nginx-config-gen

Describe your web sites in a few lines of YAML and get nginx server blocks for them: reverse proxies, PHP-FPM applications and static files, with or without TLS. `nginx-gen` tests the result with nginx itself before it goes live and puts the old files back if nginx refuses the new ones.

## Install

```bash
go install github.com/kasidit-wansudon/nginx-config-gen/cmd/nginx-gen@latest
```

Go 1.24 or newer. `validate` and `apply` need the `nginx` binary, the other commands do not.

## Quick start

```bash
cd examples                               # has a sites.yaml
nginx-gen validate                        # sites.yaml: 3 sites, accepted by nginx
nginx-gen generate --dry-run              # print the files
```

`validate` works on a laptop too: it runs `nginx -t` in a temporary directory, with other ports and a throwaway certificate, so it needs neither root nor your real certificates.

On the server:

```bash
sudo nginx-gen diff  --output /etc/nginx/conf.d  # what would change
sudo nginx-gen apply --output /etc/nginx/conf.d  # write, test, reload
```

The directory must be one that your `nginx.conf` includes with `*.conf`. `diff` needs root only to look for Let's Encrypt certificates, whose directory is closed to others.

## sites.yaml

```yaml
sites:
  - domain: api.example.com
    type: proxy
    upstream: http://127.0.0.1:8080      # also https://… or http://unix:/run/app.sock
    max_body_size: 20m
    headers:
      X-Frame-Options: DENY
    rate_limit:                          # per client address, answers 429
      zone: api
      rate: 100r/m
      burst: 20                          # requests allowed at once, 20 is the default
    ssl:
      provider: letsencrypt
      email: admin@example.com

  - domain: app.example.com
    aliases: [www.app.example.com]
    type: php
    root: /var/www/app/current/public
    php_socket: /var/run/php/php8.3-fpm.sock   # or 127.0.0.1:9000
    ssl:
      cert: /etc/ssl/certs/app.crt
      key: /etc/ssl/private/app.key

  - domain: static.example.com
    type: static
    root: /var/www/static
    cache_max_age: 30d                   # HTML pages are always revalidated
    gzip: false                          # on by default
```

Settings for all sites, at the top level: `nginx_version`, `ipv6: true`, `letsencrypt_dir` (`/etc/letsencrypt/live`) and `acme_root` (`/var/www/letsencrypt`).

**Set `nginx_version: "1.24.0"` (what `nginx -v` says) if your nginx is older than 1.25.1.** HTTP/2 is switched on differently there, and the file would be refused.

Unknown keys, a domain used twice, a limit zone used twice or an option that has no effect on the type of site are errors. nginx would accept some of these and quietly ignore them.

## Commands

| | |
|---|---|
| `generate --output DIR` | write the files; `--dry-run` prints them, `--watch` keeps running and writes again when the YAML file changes |
| `validate` | check the YAML file, then `nginx -t` in a sandbox |
| `diff --output DIR` | unified diff of what `apply` would do; exit code 1 if there is something |
| `apply --output DIR` | write, `nginx -t`, reload; `--nginx` and `--nginx-conf` choose the binary and main file |

All take `--config FILE` (default `sites.yaml`). Exit code 2 is an error.

Each file starts with a line that says which YAML file it came from. Only files with that line are ever replaced, or removed when their site is gone from the YAML file. A file you wrote by hand is never touched. Several YAML files can share a directory if their names differ.

## The first certificate

nginx does not start with a certificate that is missing, and certbot cannot fetch one over HTTP while nginx is down. So `apply` and `diff` look whether the certificate is on this machine. If not, the site answers only the ACME challenge at first, and `apply` prints the `certbot` command to run. Run `apply` once more afterwards. `generate` does not look and always writes the full site.

This tool does not call certbot itself.

## Details in the output

- `/upload.jpg/x.php` and `/.git/hook.php` never reach PHP, and dot files are not served (except `/.well-known/`).
- PHP gets the resolved path of the script, so a deployment that swaps a `current` symlink works with opcache.
- A header set here replaces the one the application sends instead of appearing twice.
- An upstream with a path, `http://app/v1`, turns `/users` into `/v1/users`. Plain nginx would make it `/v1users` without a trailing slash.
- `$name` in a header value is an nginx variable. nginx has no way to write a literal dollar sign.

## Limits

- One upstream per site: no load balancing, no WebSocket upgrade, no extra locations or raw snippets.
- nginx looks up the host name of an upstream when it loads the file. A name that resolves only on the server makes `validate` fail elsewhere.
- No default server: a request for an unknown host name gets the first site that nginx has read.
- The certificate of an `https://` upstream is not verified, which is the default of nginx.
- `apply` was tested against nginx 1.27 on macOS, not as root and not on ports 80 and 443. The syntax for older versions follows the nginx documentation; no such version was run.
- For Let's Encrypt there is a test of the challenge path and of the switch to HTTPS, but no real certificate was requested.

## Tests

```bash
go test ./...
```

If `nginx` is installed, the tests start it with the generated files on free ports and send requests: redirects, limits, caching, compression, a FastCGI backend, a refused configuration. Without nginx these tests are skipped.

## License

MIT
