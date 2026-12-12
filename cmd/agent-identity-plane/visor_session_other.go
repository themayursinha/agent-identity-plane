//go:build !unix

package main

import (
	"fmt"
	"os"
)

func reserveActorPipe() (*os.File, *os.File, error) {
	return nil, nil, fmt.Errorf("visor-session: exec is supported on Unix only")
}

func execVisor(string, []string, []byte, *os.File, *os.File) error {
	return fmt.Errorf("visor-session: exec is supported on Unix only")
}
