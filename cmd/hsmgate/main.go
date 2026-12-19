// hsmgate: a policy-checked network door in front of a key token. Subcommands: serve, check, unlock, dev (a throw-away service to try it), ca, encrypt, decrypt, setup, ping, version.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"golang.org/x/term"

	"github.com/zystem/hsmgate/internal/config"
	"github.com/zystem/hsmgate/internal/say"
	"github.com/zystem/hsmgate/internal/server"
)

// version is set at build time (-X main.version=...)
var version = "dev"

const usage = `hsmgate: a policy-checked door in front of a key token.

usage: hsmgate <command> [flags]       (hsmgate <command> -h shows the flags of a command)

  dev       start a throw-away service to try hsmgate: no hardware, nothing to prepare
  serve     run the service
  check     load a configuration, open the tokens and list every key version; starts nothing, needs no PIN
  unlock    give a card its PIN (to the running service, over its admin socket)
  encrypt   seal a value (or the files of a directory) with a key of the service
  decrypt   open what encrypt sealed
  ca        make the certificates: the authority, the service, the clients (init, setup, server, client, list)
  setup     the terminal tool: menus for keys, clients and settings, and a quick setup (a separate program: hsmgate-setup)
  ping      connect to the listener (a container health check; a TCP connect, or the whole TLS handshake with a certificate that has no rights)
  version   print the version

Documentation: https://github.com/zystem/hsmgate#readme`

// commandHelp is the line under "usage:" of serve, check and unlock.
var commandHelp = map[string]string{
	"serve":  "Runs the service until SIGINT or SIGTERM (then the tokens are logged out). SIGHUP reloads the configuration, the policy and the certificates.",
	"check":  "Loads the configuration, opens the tokens and prints every key version with its holders, their state and the fingerprint of the public key. Starts nothing and needs no PIN: a pin_file is read, never sent, so a card shows locked. Exit status 0 means the configuration is good.",
	"unlock": "Hands the PIN of a card to the running service over its admin socket (admin_socket of the configuration). The PIN is read from the terminal without echo, or from standard input with -pin-stdin; it is never an argument and stays in memory only.",
}

func die(err error) {
	fmt.Fprintln(os.Stderr, "hsmgate:", err)
	os.Exit(1)
}

func main() {
	server.Version = version // the Transit face tells it to a client with a verified certificate
	if code, ok := command(os.Args); ok {
		os.Exit(code)
	}
	if len(os.Args) < 2 || (os.Args[1] != "serve" && os.Args[1] != "check" && os.Args[1] != "unlock") {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	runService(os.Args[1], os.Args[2:])
}

// command runs the commands that are not serve, check or unlock and returns their exit code; ok is false for any other word.
func command(args []string) (code int, ok bool) {
	if len(args) < 2 {
		return 0, false
	}
	rest := args[2:]
	switch args[1] {
	case "encrypt":
		return runEncrypt(rest, os.Stdin, os.Stdout, os.Stderr), true
	case "decrypt":
		return runDecrypt(rest, os.Stdin, os.Stdout, os.Stderr), true
	case "ca":
		return runCA(rest, os.Stdout, os.Stderr), true
	case "setup":
		return runSetup(rest, os.Stdout, os.Stderr), true
	case "ping":
		return runPing(rest, os.Stderr), true
	case "dev":
		if err := runDev(rest); err != nil && !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "hsmgate:", err)
			return 1, true
		}
		return 0, true
	case "version":
		if len(args) == 2 {
			fmt.Println("hsmgate", version)
			return 0, true
		}
	case "help", "-h", "-help", "--help":
		fmt.Println(usage)
		return 0, true
	}
	return 0, false
}

// runService runs serve, check or unlock: they all read the configuration.
func runService(cmd string, args []string) {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: hsmgate %s -config hsmgate.yaml%s\n\n%s\n\n", cmd, map[string]string{"unlock": " -token NAME [-pin-stdin]"}[cmd], commandHelp[cmd])
		fs.PrintDefaults()
	}
	path := fs.String("config", "hsmgate.yaml", "configuration file")
	var tokenName string
	var pinStdin bool
	if cmd == "unlock" {
		fs.StringVar(&tokenName, "token", "", "the token to unlock (a name in tokens: of the configuration)")
		fs.BoolVar(&pinStdin, "pin-stdin", false, "read the PIN from standard input instead of the terminal")
	}
	_ = fs.Parse(args) // the flag set exits on a mistake (ExitOnError)
	cfg, err := config.Load(*path)
	if err != nil {
		die(err)
	}
	if cmd == "unlock" {
		if err := unlock(cfg, tokenName, pinStdin); err != nil {
			die(err)
		}
		return
	}
	newServer := server.New
	if cmd == "check" {
		newServer = server.NewCheck // a pin_file is not sent: a wrong PIN would cost a try of the card
	}
	s, err := newServer(cfg, nil)
	if err != nil {
		die(err)
	}
	warnAudiences(os.Stderr, cfg)
	if cmd == "check" {
		for _, line := range s.Describe() {
			fmt.Println(line)
		}
		fmt.Println("configuration ok")
		return
	}
	if err := serve(s, cfg, *path, nil); err != nil {
		die(err)
	}
}

// warnAudiences says which "aud" checks are off (allow_any_audience): at start, at `check` and after a reload.
func warnAudiences(w io.Writer, cfg *config.Config) {
	for _, name := range cfg.UncheckedAudiences() {
		say.F(w, "hsmgate: warning: %s is empty: the \"aud\" of a JWT is not checked there, a JWT signed for another service with the same key is taken\n", name)
	}
}

// serve runs the service until it is told to stop (SIGINT, SIGTERM): the admin socket, the reload on SIGHUP, the listener. It returns nil after a requested stop, once the
// tokens are logged out. listening, when not nil, is called with the address as soon as the listener is open.
func serve(s *server.Server, cfg *config.Config, path string, listening func(net.Addr)) error {
	if cfg.AdminSocket != "" {
		go func() { die(s.ServeAdmin(cfg.AdminSocket)) }()
	}
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			if err := s.ReopenAudit(); err != nil {
				fmt.Fprintln(os.Stderr, "hsmgate: audit file not reopened, the old one stays in use:", err)
			}
			next, err := config.Load(path)
			if err == nil {
				err = s.Reload(next)
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, "hsmgate: reload refused, nothing changed:", err)
			} else {
				fmt.Fprintln(os.Stderr, "hsmgate: configuration reloaded")
				warnAudiences(os.Stderr, next)
			}
		}
	}()
	stop := make(chan os.Signal, 1)
	stopped := make(chan struct{})
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-stop
		s.Close() // stops the listener, then logs the tokens out and makes them forget the PIN
		fmt.Fprintln(os.Stderr, "hsmgate: stopped, tokens logged out")
		close(stopped)
	}()
	l, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "hsmgate: listening on", l.Addr())
	if listening != nil {
		listening(l.Addr())
	}
	err = s.Serve(l)
	if errors.Is(err, http.ErrServerClosed) { // a requested stop is not a failure: wait for the tokens to be closed
		<-stopped
		return nil
	}
	return err
}

// unlock hands a PIN to the running service over its admin socket. The PIN is read from the terminal without echo (or from standard input) and is never an argument.
func unlock(cfg *config.Config, token string, fromStdin bool) error {
	if cfg.AdminSocket == "" || token == "" {
		return fmt.Errorf("unlock needs admin_socket in the configuration and -token NAME")
	}
	pin, err := readPIN(token, fromStdin)
	if err != nil {
		return err
	}
	cl := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", cfg.AdminSocket)
	}}}
	body, _ := json.Marshal(map[string]string{"token": token, "pin": pin})
	resp, err := cl.Post("http://admin/unlock", "application/json", strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }() // the body was read; a failed close changes nothing
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s", strings.TrimSpace(string(out)))
	}
	fmt.Print(string(out))
	return nil
}

// readPIN reads a PIN from the terminal without echo, or from standard input. It is never an argument.
func readPIN(token string, fromStdin bool) (string, error) {
	if fromStdin {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && err != io.EOF {
			return "", err
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	fmt.Fprint(os.Stderr, "PIN for "+token+": ")
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
