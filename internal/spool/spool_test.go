package spool

import (
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestCommitVerifyReconcile(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	w, _ := s.Create()
	io.WriteString(w, "Subject: x\r\n\r\nbody\r\n")
	rel, sum, size, err := w.Commit("01JF3W2Q8Z4B6N0C9D5E7F1G2H")
	if err != nil || size != 20 {
		t.Fatalf("commit %v %d", err, size)
	}
	want := sha256.Sum256([]byte("Subject: x\r\n\r\nbody\r\n"))
	if string(sum) != string(want[:]) {
		t.Fatal("checksum")
	}
	if err := s.Verify(rel, sum); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(filepath.Join(dir, "msg", rel))
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	// An aborted write and a crash leftover in tmp/.
	w2, _ := s.Create()
	w2.Write([]byte("partial"))
	w2.Abort()
	os.WriteFile(filepath.Join(dir, "tmp", "msg-crash"), []byte("x"), 0o600)
	if n, _ := s.CleanTmp(); n != 1 {
		t.Fatalf("cleaned %d", n)
	}
	// Orphan file and missing file.
	w3, _ := s.Create()
	w3.Write([]byte("orphan"))
	orphanRel, _, _, _ := w3.Commit("01ORPHAN0000000000000000000")
	orphans, missing, err := s.Reconcile(map[string]string{rel: "a", "ff/missing.eml": "b"})
	if err != nil || len(orphans) != 1 || orphans[0] != orphanRel || len(missing) != 1 {
		t.Fatalf("reconcile %v %v %v", orphans, missing, err)
	}
	if _, err := s.Open("../../etc/passwd"); err == nil {
		t.Fatal("path traversal")
	}
	if used, free := s.Usage(); used == 0 || free <= 0 {
		t.Fatalf("usage %d %f", used, free)
	}
}
