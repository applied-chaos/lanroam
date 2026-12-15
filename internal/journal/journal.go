// Package journal records system changes before they are made so they can be undone after a crash.
package journal

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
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
}

type line struct {
	Op   *Op    `json:"op,omitempty"`
	Done uint64 `json:"done,omitempty"`
}

// Journal is an append-only, fsynced log of changes and their completions.
type Journal struct {
	mu      sync.Mutex
	path    string
	f       *os.File
	next    uint64
	pending []Op
}

// Open loads the journal at path, creating it root-only if absent. A torn final line is dropped.
func Open(path string) (*Journal, error) {
	j := &Journal{path: path, next: 1}
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var l line
		if json.Unmarshal(sc.Bytes(), &l) != nil {
			break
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
		return nil, err
	}
	return j, nil
}

// rewrite compacts the file to the pending ops, which also drops any torn tail.
func (j *Journal) rewrite() error {
	if j.f != nil {
		_ = j.f.Close()
	}
	var buf bytes.Buffer
	for i := range j.pending {
		b, _ := json.Marshal(line{Op: &j.pending[i]})
		buf.Write(append(b, '\n'))
	}
	tmp := j.path + ".tmp"
	if err := writeSynced(tmp, buf.Bytes()); err != nil {
		return err
	}
	if err := os.Rename(tmp, j.path); err != nil {
		return err
	}
	f, err := os.OpenFile(j.path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	j.f = f
	return nil
}

func writeSynced(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func (j *Journal) append(l line) error {
	b, _ := json.Marshal(l)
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

// Replay undoes the given ops newest first, completing each on success and stopping at the first error.
func (j *Journal) Replay(undo func(Op) error) error { return j.undoAll(j.Pending(), undo) }

// ReplayFor is Replay limited to one Network.
func (j *Journal) ReplayFor(network string, undo func(Op) error) error {
	return j.undoAll(j.PendingFor(network), undo)
}

func (j *Journal) undoAll(ops []Op, undo func(Op) error) error {
	for _, op := range slices.Backward(ops) {
		if err := undo(op); err != nil {
			return err
		}
		if err := j.Complete(op.ID); err != nil {
			return err
		}
	}
	return nil
}
