// Package policy stores the user's visibility decisions for the top-level
// entries of the watched directory.
//
// The store is root-only on purpose: it names entries that are hidden from
// every other process, so it must not be readable by them.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// State is the visibility of one entry.
type State string

const (
	// Allowed means the user approved the entry: it is visible to everyone.
	Allowed State = "allowed"
	// Denied means the user rejected it: hidden, and review will not ask again.
	Denied State = "denied"
	// Pending means no decision was made: hidden.
	Pending State = "pending"
)

func (s State) Valid() bool {
	return s == Allowed || s == Denied
}

// Decision records one verdict and how it was reached.
type Decision struct {
	State     State     `json:"state"`
	DecidedAt time.Time `json:"decided_at"`
	// Via names the channel the verdict came through, e.g. "repl" or "ipc".
	Via string `json:"via"`
}

type fileFormat struct {
	Version int                 `json:"version"`
	Dir     string              `json:"dir,omitempty"`
	Entries map[string]Decision `json:"entries"`
}

// Store keeps decisions in memory and mirrors them to a JSON file.
type Store struct {
	mu    sync.Mutex
	path  string
	dir   string
	entry map[string]Decision
}

// Load reads the decisions at path. A missing file is an empty store; the
// file is only created by the first change. dir is recorded in the file so a
// policy is not accidentally reused for a different directory.
func Load(path, dir string) (*Store, error) {
	s := &Store{path: path, dir: dir, entry: map[string]Decision{}}

	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return s, nil
	case err != nil:
		return nil, fmt.Errorf("reading policy: %w", err)
	}

	var f fileFormat
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	if f.Version != 1 {
		return nil, fmt.Errorf("%s: unsupported policy version %d", path, f.Version)
	}
	if f.Dir != "" && dir != "" && filepath.Clean(f.Dir) != filepath.Clean(dir) {
		return nil, fmt.Errorf("%s holds decisions for %s, not for %s", path, f.Dir, dir)
	}
	s.entry = f.Entries
	if s.entry == nil {
		s.entry = map[string]Decision{}
	}
	return s, nil
}

// State returns the current state of a name. Unknown names are Pending.
func (s *Store) State(name string) State {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d, ok := s.entry[name]; ok {
		return d.State
	}
	return Pending
}

// Allowed lists the approved names.
func (s *Store) Allowed() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for name, d := range s.entry {
		if d.State == Allowed {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// Snapshot returns all recorded decisions.
func (s *Store) Snapshot() map[string]Decision {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]Decision, len(s.entry))
	for name, d := range s.entry {
		out[name] = d
	}
	return out
}

// Set records a state for a name. Pending removes the decision.
func (s *Store) Set(name string, state State, via string) error {
	if !state.Valid() && state != Pending {
		return fmt.Errorf("invalid state %q", state)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	next := make(map[string]Decision, len(s.entry)+1)
	for n, d := range s.entry {
		next[n] = d
	}
	if state == Pending {
		delete(next, name)
	} else {
		next[name] = Decision{State: state, DecidedAt: time.Now().UTC(), Via: via}
	}
	if err := s.persist(next); err != nil {
		return err
	}
	s.entry = next
	return nil
}

// Write persists the current decisions. It is used after the store was
// pre-populated, e.g. by SetMany.
func (s *Store) Write() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.persist(s.entry)
}

// SetMany records several states in one go and persists them once.
func (s *Store) SetMany(states map[string]State, via string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	next := make(map[string]Decision, len(s.entry)+len(states))
	for n, d := range s.entry {
		next[n] = d
	}
	for name, state := range states {
		if !state.Valid() && state != Pending {
			return fmt.Errorf("invalid state %q", state)
		}
		if state == Pending {
			delete(next, name)
			continue
		}
		next[name] = Decision{State: state, DecidedAt: time.Now().UTC(), Via: via}
	}
	if err := s.persist(next); err != nil {
		return err
	}
	s.entry = next
	return nil
}

// persist replaces the file contents atomically. Callers hold the lock.
func (s *Store) persist(entries map[string]Decision) error {
	data, err := json.MarshalIndent(fileFormat{Version: 1, Dir: s.dir, Entries: entries}, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding policy: %w", err)
	}
	data = append(data, '\n')

	if dir := filepath.Dir(s.path); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("creating policy directory: %w", err)
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), "."+filepath.Base(s.path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("writing policy: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		tmp.Close()
		os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("writing policy: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("writing policy: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("writing policy: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("writing policy: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("writing policy: %w", err)
	}
	return nil
}
