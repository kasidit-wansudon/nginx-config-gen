package nginxgen

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/aymanbagabas/go-udiff"
)

// Change is one file that has to be written, or removed when After is empty.
type Change struct {
	Path          string
	Before, After string
}

func (c Change) String() string {
	switch {
	case c.Before == "":
		return "create " + c.Path
	case c.After == "":
		return "remove " + c.Path
	}
	return "update " + c.Path
}

// Diff is the change in unified format.
func (c Change) Diff() string {
	before, after := c.Path, c.Path
	if c.Before == "" {
		before = "/dev/null"
	}
	if c.After == "" {
		after = "/dev/null"
	}
	return udiff.Unified(before, after, c.Before, c.After)
}

// Plan compares files with what is in dir. Files of sites that left the YAML
// file are removed. A file is only ever touched when its first line says that it
// was generated from the same YAML file; anything else in its place is an error.
func (c *Config) Plan(dir string, files map[string]string) ([]Change, error) {
	mark, _, _ := strings.Cut(slices.Collect(maps.Values(files))[0], "\n")
	present, err := filepath.Glob(filepath.Join(globEscape(dir), "*.conf"))
	if err != nil {
		return nil, err
	}
	if info, err := os.Stat(dir); err != nil {
		return nil, err
	} else if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}
	var changes []Change
	for _, name := range slices.Sorted(maps.Keys(files)) {
		file := filepath.Join(dir, name)
		text, err := os.ReadFile(file)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		if err == nil && !strings.HasPrefix(string(text), mark+"\n") {
			return nil, fmt.Errorf("%s was not generated from %s; move it away first", file, c.source)
		}
		if string(text) != files[name] {
			changes = append(changes, Change{file, string(text), files[name]})
		}
	}
	for _, file := range present {
		if _, wanted := files[filepath.Base(file)]; wanted {
			continue
		}
		text, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(string(text), mark+"\n") {
			changes = append(changes, Change{file, string(text), ""})
		}
	}
	return changes, nil
}

func globEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`).Replace(s)
}

// Write carries out the changes. If one fails, the ones before it are undone.
func Write(changes []Change) error {
	for i, c := range changes {
		if err := put(c.Path, c.After); err != nil {
			return errors.Join(err, undo(changes[:i]))
		}
	}
	return nil
}

func undo(changes []Change) error {
	var errs []error
	for _, c := range changes {
		if err := put(c.Path, c.Before); err != nil {
			errs = append(errs, fmt.Errorf("could not restore: %w", err))
		}
	}
	return errors.Join(errs...)
}

// put replaces a file in one step, so nginx never reads half of it. The name of
// the temporary file starts with a dot and does not end in .conf: neither of the
// usual include patterns matches it.
func put(file, text string) error {
	if text == "" {
		if err := os.Remove(file); !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	f, err := os.CreateTemp(filepath.Dir(file), ".nginx-gen-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // fails after the rename, as it should
	_, err = f.WriteString(text)
	if err = errors.Join(err, f.Chmod(0o644), f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), file)
}

// WaitingForCertificate reports whether the site wants a Let's Encrypt
// certificate that this machine does not have yet.
func (c *Config) WaitingForCertificate(s Site) bool {
	return errors.Is(c.findCertificate(s), fs.ErrNotExist)
}

func (c *Config) findCertificate(s Site) error {
	if s.SSL == nil || s.SSL.Provider != "letsencrypt" {
		return nil
	}
	cert, _ := c.certificate(s)
	_, err := os.Stat(cert)
	return err
}

// RenderHere is Render for the machine it runs on. nginx does not start when a
// certificate is missing, and certbot cannot get one while nginx is down. So a
// site without its certificate answers only the ACME challenge at first.
func (c *Config) RenderHere() (map[string]string, error) {
	for _, s := range c.Sites {
		// certbot keeps its directory closed to everybody but root.
		if err := c.findCertificate(s); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("cannot see whether %s has a certificate, try it as root: %w", s.Domain, err)
		}
	}
	return c.render(options{httpPort: 80, httpsPort: 443, bootstrap: c.WaitingForCertificate})
}

// Certbot is the shell command that gets the certificate of a site.
func (c *Config) Certbot(s Site) string {
	root := "'" + strings.ReplaceAll(c.ACMERoot, "'", `'\''`) + "'"
	cmd := fmt.Sprintf("mkdir -p %s && certbot certonly --webroot -w %s --cert-name %s -m %s", root, root, s.Domain, s.SSL.Email)
	for _, name := range append([]string{s.Domain}, s.Aliases...) {
		cmd += " -d " + name
	}
	return cmd + " --deploy-hook 'nginx -s reload'"
}

// Apply writes the changes, lets nginx check its whole configuration and reloads
// it. When nginx refuses, the files are put back and nothing was reloaded. The
// changes may repair a configuration that is broken now.
func Apply(ctx context.Context, n Nginx, changes []Change) error {
	before := n
	before.Warnings = nil
	brokenBefore := before.run(ctx, "-t")
	if err := Write(changes); err != nil {
		return err
	}
	err := n.run(ctx, "-t")
	if err == nil {
		err = n.run(ctx, "-s", "reload")
	}
	if err != nil {
		if undoErr := undo(changes); undoErr != nil {
			return errors.Join(err, undoErr)
		}
		if brokenBefore != nil {
			return fmt.Errorf("the previous files are back in place, but nginx had already refused them: %w", err)
		}
		return fmt.Errorf("the previous files are back in place: %w", err)
	}
	return nil
}
