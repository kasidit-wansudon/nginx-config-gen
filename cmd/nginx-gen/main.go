// Command nginx-gen writes nginx server blocks from a YAML file.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	nginxgen "github.com/kasidit-wansudon/nginx-config-gen"
)

const usage = `Usage: nginx-gen COMMAND [flags]

  generate   write one file per site into --output, or print them with --dry-run
  validate   check the YAML file and run nginx -t on the result in a sandbox
  diff       show what apply would change; exit 1 if there is something
  apply      write, test with nginx -t, reload; put everything back on failure

Run nginx-gen COMMAND -h for the flags.
`

// errDiffers makes diff exit with 1, like diff(1). Everything else exits with 2.
var errDiffers = errors.New("differs")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
	case errors.Is(err, errDiffers):
		os.Exit(1)
	default:
		fmt.Fprintln(os.Stderr, "nginx-gen:", err)
		os.Exit(2)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		args = []string{"help"}
	}
	command := args[0]
	fs := flag.NewFlagSet("nginx-gen "+command, flag.ContinueOnError)
	fs.SetOutput(stderr)
	file := fs.String("config", "sites.yaml", "YAML `file`")
	var output string
	nginx := nginxgen.Nginx{Warnings: stderr}
	var dryRun, watch bool
	if command != "validate" {
		fs.StringVar(&output, "output", "", "`directory` of the generated files")
	}
	if command == "validate" || command == "apply" {
		fs.StringVar(&nginx.Binary, "nginx", "nginx", "nginx `binary`")
	}
	switch command {
	case "generate":
		fs.BoolVar(&dryRun, "dry-run", false, "print instead of writing")
		fs.BoolVar(&watch, "watch", false, "keep running and write again whenever the YAML file changes")
	case "apply":
		fs.StringVar(&nginx.Conf, "nginx-conf", "", "main nginx configuration `file`, if not the default one")
	case "validate", "diff":
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return nil
	default:
		return fmt.Errorf("unknown command %q\n\n%s", command, usage)
	}
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if output == "" && command != "validate" && !dryRun {
		return errors.New("--output is missing")
	}
	if watch && !dryRun {
		return watchFile(ctx, *file, time.Second, stderr, func() error { return generate(*file, output, false, stdout) })
	}
	switch command {
	case "generate":
		return generate(*file, output, dryRun, stdout)
	case "validate":
		c, err := nginxgen.Load(*file)
		if err != nil {
			return err
		}
		if err := c.Test(ctx, nginx); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%s: %d sites, accepted by nginx\n", *file, len(c.Sites))
		return nil
	}
	return install(ctx, command, *file, output, nginx, stdout)
}

func generate(file, output string, dryRun bool, stdout io.Writer) error {
	c, err := nginxgen.Load(file)
	if err != nil {
		return err
	}
	files, err := c.Render()
	if err != nil {
		return err
	}
	if dryRun {
		for _, name := range slices.Sorted(maps.Keys(files)) {
			fmt.Fprintf(stdout, "# ---- %s ----\n%s\n", name, files[name])
		}
		return nil
	}
	changes, err := c.Plan(output, files)
	if err != nil {
		return err
	}
	if err := nginxgen.Write(changes); err != nil {
		return err
	}
	list(stdout, changes)
	return nil
}

func install(ctx context.Context, command, file, output string, nginx nginxgen.Nginx, stdout io.Writer) error {
	c, err := nginxgen.Load(file)
	if err != nil {
		return err
	}
	files, err := c.RenderHere()
	if err != nil {
		return err
	}
	changes, err := c.Plan(output, files)
	if err != nil {
		return err
	}
	if command == "diff" {
		for _, change := range changes {
			fmt.Fprint(stdout, change.Diff())
		}
		if len(changes) > 0 {
			return errDiffers
		}
		return nil
	}
	if len(changes) > 0 {
		if err := nginxgen.Apply(ctx, nginx, changes); err != nil {
			return err
		}
	}
	list(stdout, changes)
	for _, s := range c.Sites {
		if c.WaitingForCertificate(s) {
			fmt.Fprintf(stdout, "\n%s has no certificate yet and answers only the ACME challenge. Run this, then apply again:\n  mkdir -p '%s' && %s\n",
				s.Domain, c.ACMERoot, c.Certbot(s))
		}
	}
	return nil
}

func list(w io.Writer, changes []nginxgen.Change) {
	if len(changes) == 0 {
		fmt.Fprintln(w, "nothing to change")
	}
	for _, c := range changes {
		fmt.Fprintln(w, c)
	}
}

// watchFile calls act at the start and after every change of the content. It
// reads the file instead of asking the system for events: editors replace files
// in many ways, and the content is the only thing that counts. A broken file is
// reported and the output stays as it was.
func watchFile(ctx context.Context, file string, every time.Duration, stderr io.Writer, act func() error) error {
	last := []byte(nil)
	tick := time.NewTicker(every)
	defer tick.Stop()
	for first := true; ; first = false {
		text, err := os.ReadFile(file)
		if err != nil && first {
			return err
		}
		if err == nil && (first || !bytes.Equal(text, last)) { // gone for a moment while an editor saves
			last = text
			if err := act(); err != nil {
				fmt.Fprintln(stderr, "nginx-gen:", err)
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}
