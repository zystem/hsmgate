// Command apprun is the entry of the AppImage (it is the file AppRun inside it). A program, not a script, because the AppImage must run on a machine
// that has nothing but the kernel and a C library: no shell and no Python is assumed.
//
//	hsmgate-X.Y.Z-x86_64.AppImage                  no arguments: the quick setup on a first run (no configuration yet), the menus afterwards
//	hsmgate-X.Y.Z-x86_64.AppImage setup [flags]    the terminal tool (hsmgate-setup) with its flags
//	hsmgate-X.Y.Z-x86_64.AppImage serve|check|ca|encrypt|decrypt|dev|ping|version ...   the program (hsmgate) itself
//
// Run as root it uses the system layout (/etc/hsmgate, /var/log/hsmgate); run as an ordinary user it keeps everything in the home directory and listens on
// the loopback only: a way to try it or to run it without installing anything. Nothing is written inside the AppImage.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// plan says which program of the image runs for the arguments, and with which argument list (the first is the program's own path, as an exec of it had).
func plan(here string, args []string) (string, []string) {
	bin := filepath.Join(here, "usr", "bin")
	setup, program := filepath.Join(bin, "hsmgate-setup"), filepath.Join(bin, "hsmgate")
	switch {
	case len(args) == 0:
		return setup, []string{setup, "-first-run"}
	case args[0] == "setup":
		return setup, append([]string{setup}, args[1:]...)
	default:
		return program, append([]string{program}, args...)
	}
}

// environment is the environment of the program: the programs of the image first in PATH, and where they are (the setup tool starts the service with them).
func environment(here string, env []string) []string {
	bin := filepath.Join(here, "usr", "bin")
	path := bin
	out := make([]string, 0, len(env)+3)
	for _, e := range env {
		switch {
		case len(e) >= 5 && e[:5] == "PATH=":
			if e[5:] != "" { // an empty PATH must not become "bin:", which has the current directory in it
				path = bin + ":" + e[5:]
			}
		case len(e) >= 12 && e[:12] == "HSMGATE_BIN=", len(e) >= 14 && e[:14] == "HSMGATE_SETUP=":
			// replaced below
		default:
			out = append(out, e)
		}
	}
	return append(out, "PATH="+path, "HSMGATE_BIN="+filepath.Join(bin, "hsmgate"), "HSMGATE_SETUP="+filepath.Join(bin, "hsmgate-setup"))
}

func main() {
	exe, err := os.Executable() // the resolved path of this file, as `readlink -f $0` was
	if err != nil {
		fmt.Fprintln(os.Stderr, "apprun:", err)
		os.Exit(1)
	}
	here := filepath.Dir(exe)
	prog, argv := plan(here, os.Args[1:])
	err = syscall.Exec(prog, argv, environment(here, os.Environ())) // #nosec G204 G702 -- the program is one of two fixed names inside the directory of this file
	fmt.Fprintf(os.Stderr, "apprun: cannot run %s: %v\n", prog, err)
	os.Exit(127)
}
