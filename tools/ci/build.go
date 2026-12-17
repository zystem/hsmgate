package main

import (
	"debug/buildinfo"
	"debug/elf"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const hardened = "-linkmode=external -extldflags '-Wl,-z,relro,-z,now'"

// plan is how one program is built.
type plan struct {
	output string   // the file in the output directory
	dir    string   // where go build runs ("" = the repository, "tui" = the module of the setup tool)
	pkg    string   // the package to build
	env    []string // added to the environment
	flags  []string // flags before the ldflags
	ldBase string   // the ldflags without the version
	fips   bool
	static bool
}

var plans = map[string]plan{
	"hsmgate": {output: "hsmgate", pkg: "./cmd/hsmgate", env: []string{"CGO_ENABLED=1"}, flags: []string{"-buildmode=pie"}, ldBase: "-s -w " + hardened},
	"hsmgate-fips": {output: "hsmgate-fips", pkg: "./cmd/hsmgate", env: []string{"CGO_ENABLED=1", "GOFIPS140=v1.0.0"}, flags: []string{"-buildmode=pie"},
		ldBase: "-s -w " + hardened, fips: true},
	"hsmgate-setup": {output: "hsmgate-setup", dir: "tui", pkg: "./cmd/hsmgate-setup", env: []string{"CGO_ENABLED=0"}, ldBase: "-s -w", static: true},
}

// goBuildArgs is the command line of go build for a plan.
func goBuildArgs(p plan, version, out string) []string {
	args := append([]string{"build"}, p.flags...)
	args = append(args, "-trimpath", "-buildvcs=false", "-ldflags", p.ldBase+" -X main.version="+version, "-o", out, p.pkg)
	return args
}

// checkELF checks what readelf and grep checked: a position independent program, linked with BIND_NOW (the programs with cgo), and, when
// machine is given, the machine of the file.
func checkELF(path string, pie bool, machine elf.Machine) error {
	f, err := elf.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }() // opened to read only: nothing to flush
	if machine != 0 && f.Machine != machine {
		return fmt.Errorf("%s is for %v, not %v", path, f.Machine, machine)
	}
	if !pie {
		return nil
	}
	if f.Type != elf.ET_DYN {
		return fmt.Errorf("%s is not position independent (type %v)", path, f.Type)
	}
	if !bindNow(f) {
		return fmt.Errorf("%s is not linked with BIND_NOW", path)
	}
	return nil
}

func bindNow(f *elf.File) bool {
	if v, err := f.DynValue(elf.DT_FLAGS); err == nil {
		for _, x := range v {
			if x&uint64(elf.DF_BIND_NOW) != 0 {
				return true
			}
		}
	}
	if v, err := f.DynValue(elf.DT_FLAGS_1); err == nil {
		for _, x := range v {
			if x&uint64(elf.DF_1_NOW) != 0 {
				return true
			}
		}
	}
	v, err := f.DynValue(elf.DT_BIND_NOW)
	return err == nil && len(v) > 0
}

// checkFIPS checks what `go version -m | grep` checked in the FIPS build.
func checkFIPS(path string) error {
	bi, err := buildinfo.ReadFile(path)
	if err != nil {
		return err
	}
	var godebug, fips string
	for _, s := range bi.Settings {
		switch s.Key {
		case "DefaultGODEBUG":
			godebug = s.Value
		case "GOFIPS140":
			fips = s.Value
		}
	}
	if !strings.HasPrefix(godebug, "fips140=on") {
		return fmt.Errorf("%s: DefaultGODEBUG is %q, want it to start with fips140=on", path, godebug)
	}
	// the toolchain records the frozen module with its commit ("v1.0.0-c2097c7c"), as the grep of `go version -m` took it
	if !strings.HasPrefix(fips, "v1.0.0") {
		return fmt.Errorf("%s: GOFIPS140 is %q, want it to start with v1.0.0", path, fips)
	}
	return nil
}

// build: ci build -kind hsmgate|hsmgate-fips|hsmgate-setup [-version V] [-out build] [-expect-arch arm64]
func build(t *tool, args []string) error {
	fs := t.flags("build")
	kind := fs.String("kind", "", "hsmgate, hsmgate-fips or hsmgate-setup")
	version := fs.String("version", t.getenv("VERSION"), "the version in the program (the environment's VERSION by default)")
	out := fs.String("out", "build", "the directory of the result")
	arch := fs.String("expect-arch", "", "amd64 or arm64: stop if this machine, or the file built, is not that")
	if err := parse(fs, args); err != nil {
		return err
	}
	p, ok := plans[*kind]
	if !ok {
		return usageError{"-kind must be hsmgate, hsmgate-fips or hsmgate-setup"}
	}
	if *version == "" {
		return fmt.Errorf("-version (or VERSION) must be set and not empty")
	}
	var machine elf.Machine
	if *arch != "" {
		machine = map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[*arch]
		if machine == 0 {
			return usageError{"-expect-arch must be amd64 or arm64"}
		}
		if runtime.GOARCH != *arch {
			return fmt.Errorf("this machine is %s, not %s", runtime.GOARCH, *arch)
		}
	}
	outDir, err := filepath.Abs(*out)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	file := filepath.Join(outDir, p.output)
	if err := t.show(p.dir, p.env, "go", goBuildArgs(p, *version, file)...); err != nil {
		return fmt.Errorf("go build: %w", err)
	}
	if err := checkELF(file, !p.static, machine); err != nil {
		return err
	}
	if p.fips {
		if err := checkFIPS(file); err != nil {
			return err
		}
	}
	versionArg := "version"
	if p.static {
		versionArg = "-version"
	}
	return t.show("", nil, file, versionArg)
}
