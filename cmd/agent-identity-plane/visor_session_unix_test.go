//go:build unix

package main

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

func TestWriteActorPipeSucceedsForSmallPayload(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()

	payload := []byte(`{"version":"1"}`)
	if err := writeActorPipe(int(w.Fd()), payload); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload)+1)
	n, err := r.Read(got)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:n], payload) {
		t.Fatalf("got %q", got[:n])
	}
}

func TestWriteActorPipeFailsWhenPipeFull(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()

	fd := int(w.Fd())
	if err := syscall.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	junk := bytes.Repeat([]byte("x"), 4096)
	for {
		_, err := syscall.Write(fd, junk)
		if err != nil {
			break
		}
	}
	if err := writeActorPipe(fd, []byte(`{"version":"1"}`)); err == nil || !strings.Contains(err.Error(), "pipe capacity") {
		t.Fatalf("got %v", err)
	}
}

func TestVisorSessionRefusesOccupiedActorFD(t *testing.T) {
	if os.Getenv("AIP_TEST_BUSY_FD") == "1" {
		err := cmdVisorSession([]string{"-gateway", "http://127.0.0.1/session", "-dpop-key", "unused"})
		if err == nil || !strings.Contains(err.Error(), "actor fd 3 unavailable") {
			t.Fatalf("expected refusal before key loading, got %v", err)
		}
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestVisorSessionRefusesOccupiedActorFD$")
	cmd.Env = append(os.Environ(), "AIP_TEST_BUSY_FD=1")
	cmd.ExtraFiles = []*os.File{os.Stdin}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}
