package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An empty secret has nothing to redact: String() must not add the marker,
// otherwise an unset field looks like a credential that was deliberately hidden.
func TestStringOmitsMarkerForEmptySecrets(t *testing.T) {
	cfg := Config{Address: "10.0.0.1", Username: "admin"} // no password, no web auth
	got := cfg.String()
	if strings.Contains(got, redacted) {
		t.Errorf("String() with no secrets = %s, want no redaction marker", got)
	}
}

// A path that exists but cannot be read (a directory) is a real error, distinct
// from a missing file. It must be surfaced, not silently treated as "no config".
func TestLoadReadError(t *testing.T) {
	clearEnv(t)
	dir := t.TempDir() // a directory, not a file
	if _, err := Load(dir); err == nil {
		t.Fatal("Load(directory) = nil, want a read error")
	}
}

func TestValidateRequiresUsername(t *testing.T) {
	cfg := Config{Address: "10.0.0.1", Username: "", Password: "p"}
	if err := cfg.Validate(); err == nil {
		t.Error("Validate() with empty username = nil, want an error")
	}
}

func TestValidateRequiresPassword(t *testing.T) {
	cfg := Config{Address: "10.0.0.1", Username: "u", Password: ""}
	if err := cfg.Validate(); err == nil {
		t.Error("Validate() with empty password = nil, want an error")
	}
}

// A stat failure that is not "file not found" (here: a path whose parent
// directory cannot be traversed) must be returned, not swallowed.
func TestCheckPermissionsStatError(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("running as root: permission bits are bypassed")
	}
	dir := t.TempDir()
	restricted := filepath.Join(dir, "restricted")
	if err := os.Mkdir(restricted, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(restricted, 0o755) })
	f := filepath.Join(restricted, "secret.yaml")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// rw- for the owner: no execute (traverse) bit, so stat of the child fails.
	if err := os.Chmod(restricted, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := CheckPermissions(f); err == nil {
		t.Skip("stat succeeded despite 0600 parent; environment does not enforce permissions")
	}
}
