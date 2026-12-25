package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func TestGenerateThenDiff(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "sites.yaml")
	write := func(root string) {
		if err := os.WriteFile(config, []byte("sites:\n  - {domain: a.example.com, type: static, root: "+root+"}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	call := func(args ...string) (string, error) {
		var out, errs bytes.Buffer
		err := run(t.Context(), append(args, "--config", config, "--output", dir), &out, &errs)
		return out.String(), err
	}
	write("/srv/old")
	if out, err := call("generate"); err != nil || !strings.HasPrefix(out, "create ") {
		t.Fatalf("%q, %v", out, err)
	}
	if out, err := call("diff"); err != nil || out != "" {
		t.Errorf("diff of the same: %q, %v", out, err)
	}
	write("/srv/new")
	out, err := call("diff")
	if !errors.Is(err, errDiffers) || !strings.Contains(out, "-    root \"/srv/old\";\n+    root \"/srv/new\";\n") {
		t.Errorf("diff: %v\n%s", err, out)
	}
	if out, _ := call("generate", "--dry-run"); !strings.Contains(out, "/srv/new") {
		t.Errorf("dry run: %s", out)
	}
	if _, err := call("diff"); !errors.Is(err, errDiffers) {
		t.Error("the dry run wrote something")
	}
}

func TestWatchSurvivesABrokenFile(t *testing.T) {
	config := filepath.Join(t.TempDir(), "sites.yaml")
	save := func(text string) { // like an editor: write aside, then rename
		if err := errors.Join(os.WriteFile(config+"~", []byte(text), 0o600), os.Rename(config+"~", config)); err != nil {
			t.Fatal(err)
		}
	}
	var seen, errs buffer
	save("one ")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() {
		done <- watchFile(ctx, config, 5*time.Millisecond, &errs, func() error {
			text, err := os.ReadFile(config)
			if string(text) == "broken " {
				return errors.New("cannot read that")
			}
			_, _ = seen.Write(text)
			return err
		})
	}()
	until := func(b *buffer, want string) {
		t.Helper()
		for range 1000 {
			if strings.Contains(b.String(), want) {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("waited for %q, got %q", want, b.String())
	}
	until(&seen, "one ")
	save("broken ")
	until(&errs, "cannot read that")
	save("two ")
	until(&seen, "one two ")
	time.Sleep(50 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
	if got := seen.String(); got != "one two " {
		t.Errorf("ran again without a change: %q", got)
	}
}

func TestWrongUse(t *testing.T) {
	for _, args := range []string{"deploy", "generate", "generate --config missing.yaml --output /tmp", "validate extra", "apply --watch"} {
		if err := run(t.Context(), strings.Fields(args), new(bytes.Buffer), new(bytes.Buffer)); err == nil {
			t.Errorf("%s: no error", args)
		}
	}
}

// nginx is replaced by a script that writes down how it was called.
func TestApplyOnAFreshMachine(t *testing.T) {
	dir := t.TempDir()
	config, sites, calls := filepath.Join(dir, "sites.yaml"), filepath.Join(dir, "conf.d"), filepath.Join(dir, "calls")
	fake := filepath.Join(dir, "nginx")
	err := errors.Join(
		os.Mkdir(sites, 0o700),
		os.WriteFile(fake, []byte("#!/bin/sh\necho \"$@\" >> '"+calls+"'\n"), 0o700),
		os.WriteFile(config, []byte("letsencrypt_dir: "+dir+"/live\nsites:\n"+
			"  - {domain: a.example.com, type: static, root: /srv, ssl: {provider: letsencrypt, email: a@example.com}}\n"), 0o600))
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"apply", "--config", config, "--output", sites, "--nginx", fake, "--nginx-conf", "/x/nginx.conf"}
	for i, wantCalls := range []string{"-c /x/nginx.conf -t\n-c /x/nginx.conf -t\n-c /x/nginx.conf -s reload\n", ""} { // the second run has nothing to do
		_ = os.Remove(calls)
		var out bytes.Buffer
		if err := run(t.Context(), args, &out, new(bytes.Buffer)); err != nil {
			t.Fatal(err)
		}
		got, _ := os.ReadFile(calls)
		if string(got) != wantCalls {
			t.Errorf("run %d called nginx with\n%swant\n%s", i+1, got, wantCalls)
		}
		if !strings.Contains(out.String(), "certbot certonly --webroot -w '/var/www/letsencrypt' --cert-name a.example.com") {
			t.Errorf("run %d does not say how to get the certificate:\n%s", i+1, out.String())
		}
	}
}
