package nginxgen

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlanLeavesForeignFilesAlone(t *testing.T) {
	dir := t.TempDir()
	put := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := mustLoad(t, site())
	files, err := c.Render()
	if err != nil {
		t.Fatal(err)
	}
	put("by-hand.conf", "server {}\n")
	put("other.conf", strings.Replace(files["a.example.com.conf"], "sites.yaml", "more-sites.yaml", 1))
	put("gone.example.com.conf", files["a.example.com.conf"])
	put("backup.conf.bak", files["a.example.com.conf"])

	changes, err := c.Plan(dir, files)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, change := range changes {
		got = append(got, strings.Replace(change.String(), dir+"/", "", 1))
	}
	if strings.Join(got, ", ") != "create a.example.com.conf, remove gone.example.com.conf" {
		t.Errorf("planned %q", got)
	}
	if err := Write(changes); err != nil {
		t.Fatal(err)
	}
	// nginx may run as another user than the one who writes.
	if info, err := os.Stat(filepath.Join(dir, "a.example.com.conf")); err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("mode of a new file: %v, %v", info, err)
	}
	if again, err := c.Plan(dir, files); err != nil || len(again) != 0 {
		t.Errorf("second run: %v, %v", again, err)
	}

	put("a.example.com.conf", "# written by somebody\n")
	if _, err := c.Plan(dir, files); err == nil || !strings.Contains(err.Error(), "was not generated from sites.yaml") {
		t.Errorf("a file written by hand would be replaced: %v", err)
	}
}

func TestWriteUndoesHalfTheWork(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "a.conf")
	if err := os.WriteFile(first, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := Write([]Change{{first, "old", "new"}, {filepath.Join(dir, "missing", "b.conf"), "", "new"}})
	text, _ := os.ReadFile(first)
	if err == nil || string(text) != "old" {
		t.Errorf("error %v, first file holds %q", err, text)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".*")); len(left) != 0 {
		t.Errorf("temporary files stay behind: %v", left)
	}
}
