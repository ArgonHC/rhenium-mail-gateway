// Package spool stores message bodies crash-safely on disk.
//
// A message is written to tmp/, fsynced, renamed into msg/<shard>/<id>.eml
// and the directory fsynced before the queue index row is committed; only
// then does the SMTP client receive "250". Anything left in tmp/ after a
// crash was never acknowledged and is deleted at startup.
package spool

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Spool is a spool directory.
type Spool struct{ dir string }

// Open prepares dir (mode 0700) and its tmp/ and msg/ subdirectories.
func Open(dir string) (*Spool, error) {
	for _, d := range []string{dir, filepath.Join(dir, "tmp"), filepath.Join(dir, "msg"), filepath.Join(dir, "orphans")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	return &Spool{dir: dir}, nil
}

// Dir returns the spool directory.
func (s *Spool) Dir() string { return s.dir }

// Writer writes one message.
type Writer struct {
	s    *Spool
	f    *os.File
	h    hash.Hash
	n    int64
	done bool
}

// Create starts a new message file in tmp/.
func (s *Spool) Create() (*Writer, error) {
	f, err := os.CreateTemp(filepath.Join(s.dir, "tmp"), "msg-*")
	if err != nil {
		return nil, err
	}
	return &Writer{s: s, f: f, h: sha256.New()}, nil
}

func (w *Writer) Write(p []byte) (int, error) {
	n, err := w.f.Write(p)
	w.h.Write(p[:n])
	w.n += int64(n)
	return n, err
}

// Size returns the bytes written so far.
func (w *Writer) Size() int64 { return w.n }

// RelPath returns the spool-relative path of message id.
func RelPath(id string) string {
	sum := sha256.Sum256([]byte(id))
	return filepath.Join(hex.EncodeToString(sum[:1]), id+".eml")
}

// Commit makes the file durable under msg/ and returns its relative path,
// SHA-256 and size.
func (w *Writer) Commit(id string) (rel string, sum []byte, size int64, err error) {
	if w.done {
		return "", nil, 0, errors.New("spool: writer already finished")
	}
	w.done = true
	if err := w.f.Sync(); err != nil {
		w.abort()
		return "", nil, 0, err
	}
	if err := w.f.Close(); err != nil {
		os.Remove(w.f.Name())
		return "", nil, 0, err
	}
	rel = RelPath(id)
	dst := filepath.Join(w.s.dir, "msg", rel)
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		os.Remove(w.f.Name())
		return "", nil, 0, err
	}
	if err := os.Rename(w.f.Name(), dst); err != nil {
		os.Remove(w.f.Name())
		return "", nil, 0, err
	}
	if err := syncDir(filepath.Dir(dst)); err != nil {
		return "", nil, 0, err
	}
	return rel, w.h.Sum(nil), w.n, nil
}

// Abort discards the message.
func (w *Writer) Abort() {
	if !w.done {
		w.done = true
		w.abort()
	}
}

func (w *Writer) abort() {
	w.f.Close()
	os.Remove(w.f.Name())
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil && !errors.Is(err, syscall.EINVAL) {
		return err
	}
	return nil
}

func (s *Spool) path(rel string) (string, error) {
	clean := filepath.Clean(rel)
	if filepath.IsAbs(clean) || strings.HasPrefix(clean, "..") {
		return "", fmt.Errorf("spool: invalid path %q", rel)
	}
	return filepath.Join(s.dir, "msg", clean), nil
}

// Open opens a committed message.
func (s *Spool) Open(rel string) (*os.File, error) {
	p, err := s.path(rel)
	if err != nil {
		return nil, err
	}
	return os.Open(p)
}

// Verify checks a committed message against its recorded SHA-256.
func (s *Spool) Verify(rel string, want []byte) error {
	f, err := s.Open(rel)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if !equal(h.Sum(nil), want) {
		return errors.New("spool: message file does not match its recorded checksum")
	}
	return nil
}

func equal(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Remove deletes a committed message (missing files are not an error).
func (s *Spool) Remove(rel string) error {
	p, err := s.path(rel)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// CleanTmp deletes unacknowledged files left in tmp/ and returns how many.
func (s *Spool) CleanTmp() (int, error) {
	es, err := os.ReadDir(filepath.Join(s.dir, "tmp"))
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range es {
		if os.Remove(filepath.Join(s.dir, "tmp", e.Name())) == nil {
			n++
		}
	}
	return n, nil
}

// Reconcile compares msg/ with the set of known relative paths. Files that
// no index row references are moved to orphans/; known paths whose file is
// missing are returned.
func (s *Spool) Reconcile(known map[string]string) (orphans []string, missing []string, err error) {
	seen := map[string]bool{}
	root := filepath.Join(s.dir, "msg")
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if _, ok := known[rel]; ok {
			seen[rel] = true
			return nil
		}
		dst := filepath.Join(s.dir, "orphans", filepath.Base(p))
		if os.Rename(p, dst) == nil {
			orphans = append(orphans, rel)
		}
		return nil
	})
	for rel := range known {
		if !seen[rel] {
			missing = append(missing, rel)
		}
	}
	return orphans, missing, err
}

// Usage returns the bytes used by msg/ and the free-space ratio of the
// spool file system.
func (s *Spool) Usage() (used int64, free float64) {
	filepath.WalkDir(filepath.Join(s.dir, "msg"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if fi, err := d.Info(); err == nil {
				used += fi.Size()
			}
		}
		return nil
	})
	var st syscall.Statfs_t
	if syscall.Statfs(s.dir, &st) == nil && st.Blocks > 0 {
		free = float64(st.Bavail) / float64(st.Blocks)
	}
	return used, free
}

// FreeRatio returns only the free-space ratio (cheap; used per connection).
func (s *Spool) FreeRatio() float64 {
	var st syscall.Statfs_t
	if syscall.Statfs(s.dir, &st) == nil && st.Blocks > 0 {
		return float64(st.Bavail) / float64(st.Blocks)
	}
	return 1
}
