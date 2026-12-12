//go:build linux

package workerproc

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifiedWorkerImage(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "worker")
	data := []byte{0x7f,'E','L','F',1,2,3}
	want := sha256.Sum256(data)
	if err := os.WriteFile(path, data, 0555); err != nil { t.Fatal(err) }
	f, err := openVerifiedExecutable(context.Background(), path, want)
	if err != nil { t.Fatal(err) }
	defer f.Close()
	if err := os.Rename(path, path+".old"); err != nil { t.Fatal(err) }
	if err := os.WriteFile(path, []byte{0x7f,'E','L','F',9},0555); err != nil { t.Fatal(err) }
	got := make([]byte,len(data))
	if _, err := f.ReadAt(got,0); err != nil || string(got)!=string(data) { t.Fatal("verified inode replaced",err) }
	if bad, err := openVerifiedExecutable(context.Background(),path,want); err == nil { bad.Close(); t.Fatal("wrong digest accepted") }
	if err := os.Symlink(path+".old",path+".link"); err != nil { t.Fatal(err) }
	if bad, err := openVerifiedExecutable(context.Background(),path+".link",want); err == nil { bad.Close(); t.Fatal("symlink accepted") }
	if err := os.Chmod(path+".old",0755); err != nil { t.Fatal(err) }
	if bad, err := openVerifiedExecutable(context.Background(),path+".old",want); err == nil { bad.Close(); t.Fatal("writable file accepted") }
}
