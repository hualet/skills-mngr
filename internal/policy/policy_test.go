package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestMissingFileIsEmpty(t *testing.T) {
	s, err := Load(filepath.Join(t.TempDir(), "policy.json"), "/w")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := s.State("pdf"); got != Pending {
		t.Fatalf("State(pdf) = %q, want %q", got, Pending)
	}
	if len(s.Allowed()) != 0 {
		t.Fatalf("Allowed() = %v, want none", s.Allowed())
	}
}

func TestSetPersistsAndReloads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "policy.json")
	s, err := Load(path, "/w")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for name, state := range map[string]State{"pdf": Allowed, "secret": Denied, "later": Allowed} {
		if err := s.Set(name, state, "test"); err != nil {
			t.Fatalf("Set(%s): %v", name, err)
		}
	}
	if err := s.Set("later", Pending, "test"); err != nil {
		t.Fatalf("Set(later, Pending): %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("policy file was not written: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("policy file mode is %o, want 600: it names hidden entries", perm)
	}

	reloaded, err := Load(path, "/w")
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got := reloaded.State("pdf"); got != Allowed {
		t.Errorf("State(pdf) = %q, want allowed", got)
	}
	if got := reloaded.State("secret"); got != Denied {
		t.Errorf("State(secret) = %q, want denied", got)
	}
	if got := reloaded.State("later"); got != Pending {
		t.Errorf("State(later) = %q, want pending after resetting it", got)
	}
	if want := []string{"pdf"}; len(reloaded.Allowed()) != 1 || reloaded.Allowed()[0] != want[0] {
		t.Errorf("Allowed() = %v, want %v", reloaded.Allowed(), want)
	}

	// Nothing is left behind from the atomic write.
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("temporary files left behind: %v", names)
	}
}

func TestPolicyIsTiedToDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	s, _ := Load(path, "/home/u/.agents/skills")
	if err := s.Set("pdf", Allowed, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, "/somewhere/else"); err == nil {
		t.Fatal("loading a policy for a different directory must fail, not reuse the decisions")
	}
}

func TestSetManyIsAllOrNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	s, _ := Load(path, "/w")

	err := s.SetMany(map[string]State{"a": Allowed, "b": State("bogus")}, "test")
	if err == nil {
		t.Fatal("an invalid state must be rejected")
	}
	if got := s.State("a"); got != Pending {
		t.Errorf("a = %q after a failed SetMany, want pending", got)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("a failed SetMany must not write the file, stat err = %v", err)
	}

	if err := s.SetMany(map[string]State{"a": Allowed, "b": Denied}, "test"); err != nil {
		t.Fatal(err)
	}
	if s.State("a") != Allowed || s.State("b") != Denied {
		t.Errorf("states = %q, %q; want allowed, denied", s.State("a"), s.State("b"))
	}
}

func TestSnapshotIsACopy(t *testing.T) {
	s, _ := Load(filepath.Join(t.TempDir(), "policy.json"), "/w")
	s.Set("a", Allowed, "test")

	snap := s.Snapshot()
	snap["a"] = Decision{State: Denied}
	snap["b"] = Decision{State: Denied}

	if s.State("a") != Allowed || s.State("b") != Pending {
		t.Errorf("editing the snapshot changed the store: a=%q b=%q", s.State("a"), s.State("b"))
	}
}

func TestFileVersionIsChecked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	os.WriteFile(path, []byte(`{"version":99,"entries":{}}`), 0o600)
	if _, err := Load(path, "/w"); err == nil {
		t.Fatal("an unknown policy version must be refused")
	}

	// The on-disk layout the daemon writes.
	fresh := filepath.Join(t.TempDir(), "policy.json")
	s, err := Load(fresh, "/w")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set("a", Allowed, "test"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(fresh)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Version int            `json:"version"`
		Dir     string         `json:"dir"`
		Entries map[string]any `json:"entries"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	if f.Version != 1 || f.Dir != "/w" || f.Entries["a"] == nil {
		t.Errorf("unexpected file layout: %s", data)
	}
}
