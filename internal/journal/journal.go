// Package journal records system changes before they are made so they can be undone after a crash.
package journal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/applied-chaos/lanroam/internal/atomicfile"
	"os"
	"slices"
	"sync"
)

// Op is one reversible system change. Args are opaque to the journal.
type Op struct {
	ID      uint64            `json:"id,omitempty"`
	Kind    string            `json:"kind"`
	Network string            `json:"network,omitempty"`
	Args    map[string]string `json:"args,omitempty"`
	// Blocks marks a firewall change that can keep the computer offline while it stays.
	Blocks bool `json:"blocks,omitempty"`
}

type line struct {
	Op   *Op    `json:"op,omitempty"`
	Done uint64 `json:"done,omitempty"`
}

// errNotOpen stops a change going ahead unrecorded, after Close or when the file could not be reopened.
var errNotOpen = errors.New("journal is not open")

// Journal is an append-only, fsynced log of changes and their completions.
type Journal struct {
	mu      sync.Mutex
	path    string
	f       *os.File
	next    uint64
	pending []Op
}

// Open loads the journal at path, creating it root-only if absent. A torn final line is dropped;
// an unreadable line anywhere else is an error, because skipping it would lose undo records.
func Open(path string) (*Journal, error) {
	j := &Journal{path: path, next: 1}
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	lines := bytes.Split(data, []byte{'\n'})
	for i, raw := range lines {
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		var l line
		if err := json.Unmarshal(raw, &l); err != nil {
			if !hasLaterContent(lines[i+1:]) {
				break
			}
			return nil, fmt.Errorf("journal %s line %d is corrupt: %w", path, i+1, err)
		}
		switch {
		case l.Op != nil:
			j.pending = append(j.pending, *l.Op)
			j.next = max(j.next, l.Op.ID+1)
		case l.Done != 0:
			j.pending = slices.DeleteFunc(j.pending, func(o Op) bool { return o.ID == l.Done })
		}
	}
	if err := j.rewrite(); err != nil {
		_ = j.Close()
		return nil, err
	}
	return j, nil
}

func hasLaterContent(rest [][]byte) bool {
	for _, r := range rest {
		if len(bytes.TrimSpace(r)) != 0 {
			return true
		}
	}
	return false
}

// rewrite compacts the file to the pending ops, which also drops any torn tail. The old file is replaced atomically,
// so a crash leaves one or the other.
func (j *Journal) rewrite() error {
	var buf bytes.Buffer
	for i := range j.pending {
		b, err := json.Marshal(line{Op: &j.pending[i]})
		if err != nil {
			return err
		}
		buf.Write(append(b, '\n'))
	}
	// Windows cannot replace a file that is open.
	_ = j.closeFile()
	werr := atomicfile.Write(j.path, buf.Bytes(), 0o600)
	// Reopen even when the write failed: the old journal is still there and must keep taking records.
	f, err := os.OpenFile(j.path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err == nil {
		j.f = f
	}
	return errors.Join(werr, err)
}

func (j *Journal) closeFile() error {
	if j.f == nil {
		return nil
	}
	err := j.f.Close()
	j.f = nil
	return err
}

// Close releases the file. Later changes fail; closing again is harmless.
func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.closeFile()
}

func (j *Journal) append(l line) error {
	if j.f == nil {
		return errNotOpen
	}
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	if _, err := j.f.Write(append(b, '\n')); err != nil {
		return err
	}
	return j.f.Sync()
}

// Record durably logs op and returns its ID. Call it before making the change.
func (j *Journal) Record(op Op) (uint64, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	op.ID = j.next
	if err := j.append(line{Op: &op}); err != nil {
		return 0, err
	}
	j.next++
	j.pending = append(j.pending, op)
	return op.ID, nil
}

// Complete marks the op as undone or no longer needed.
func (j *Journal) Complete(id uint64) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.append(line{Done: id}); err != nil {
		return err
	}
	j.pending = slices.DeleteFunc(j.pending, func(o Op) bool { return o.ID == id })
	return nil
}

// Rename moves the pending ops of Network from to Network to, durably. Repeating it is harmless.
func (j *Journal) Rename(from, to string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.f == nil {
		return errNotOpen // rewrite would open the file again
	}
	if !slices.ContainsFunc(j.pending, func(o Op) bool { return o.Network == from }) {
		return nil
	}
	prev := j.pending
	j.pending = slices.Clone(prev)
	for i := range j.pending {
		if j.pending[i].Network == from {
			j.pending[i].Network = to
		}
	}
	if err := j.rewrite(); err != nil {
		j.pending = prev
		return err
	}
	return nil
}

// Pending returns ops not yet completed, oldest first.
func (j *Journal) Pending() []Op {
	j.mu.Lock()
	defer j.mu.Unlock()
	return slices.Clone(j.pending)
}

// PendingFor returns pending ops for one Network.
func (j *Journal) PendingFor(network string) []Op {
	return slices.DeleteFunc(j.Pending(), func(o Op) bool { return o.Network != network })
}

// Replay undoes every pending op newest first, but those that block traffic before the rest. It completes each on success
// and carries on past failures, which stay pending, so that one cannot keep the computer offline.
func (j *Journal) Replay(undo func(Op) error) error {
	ops := j.Pending()
	slices.SortStableFunc(ops, func(a, b Op) int {
		switch {
		case a.Blocks == b.Blocks:
			return 0
		case b.Blocks:
			return -1
		}
		return 1
	})
	return j.undoAll(ops, undo)
}

// ReplayFor is Replay limited to one Network, strictly newest first: a reconnect wants its filter to outlast its routes.
func (j *Journal) ReplayFor(network string, undo func(Op) error) error {
	return j.undoAll(j.PendingFor(network), undo)
}

func (j *Journal) undoAll(ops []Op, undo func(Op) error) error {
	var errs []error
	for _, op := range slices.Backward(ops) {
		err := undo(op)
		if err == nil {
			err = j.Complete(op.ID)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("undo %s: %w", op.Kind, err))
		}
	}
	return errors.Join(errs...)
}
