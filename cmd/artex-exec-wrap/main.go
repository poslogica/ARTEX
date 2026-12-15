//go:build unix

// Command artex-exec-wrap serves four roles inside artex-worker containers:
//  1. `--init`: runs as PID 1 inside the worker container, reaping all orphaned
//     children (including setsid/nohup/double-fork descendants) on SIGCHLD until
//     SIGTERM/SIGINT.
//  2. `--kill-uid <uid>`: executed as uid 10001 by artex-runner on Kill() (keeps --cap-drop ALL intact without CAP_KILL); scans /proc
//     directly (trusting zero agent-writable state), sends SIGTERM then SIGKILL to
//     every process owned by <uid> other than PID 1 and the killer itself, and
//     exits 0 only when verified zero matching processes remain.
//  3. `[--landlock=enforce|required|off] [--allow-read=<dir>|--allow-write=<dir>]... <timeout_ms> -- <argv...>`:
//     executes argv (zero shell interpolation) in its own process group,
//     enforcing timeout_ms (SIGTERM -> 5s -> SIGKILL, exit 124). With enforce
//     (the runner's default) or required, the command starts inside the Landlock
//     filesystem policy; the allow flags are operator-approved extra paths the
//     runner passes for this task. Without any flag the wrapper behaves like an
//     older build, which is what keeps administrator-supplied MCP images
//     working.
//  4. `--lockdown=<enforce|required> -- <argv...>`: internal stage of role 3.
//     Applies the policy to itself and turns into argv with exec, so the command
//     and every descendant inherit the domain and the process-group leadership
//     the timeout kill relies on. enforce runs the command without the policy
//     (and says so) when this kernel or runtime cannot enforce it; required
//     fails that exec closed instead.
package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/landlock"
)

const (
	// landlockFlag lets the runner select the policy mode per exec. The flag is
	// not a security boundary: it is only read by the supervising stage that
	// artex-runner starts, and a policy can never be widened once applied, so a
	// nested copy of this command cannot gain access by passing it.
	landlockFlag = "--landlock="
	// landlockEnforce confines the command with WorkerPolicy, and degrades to
	// running it unconfined (with a warning) where the kernel or runtime cannot
	// enforce a policy. Backward compatible by design: a worker command must not
	// stop working because the host is older than Linux 5.13.
	landlockEnforce = "enforce"
	// landlockRequired is the strict variant: the same policy, but an exec that
	// cannot be confined fails closed with exit 126 instead of running.
	// It requires Landlock, not a specific ABI. Truncation control needs ABI 3+.
	landlockRequired = "required"
	// allowReadFlag and allowWriteFlag carry operator-approved extra paths for
	// this task's policy. They are validated here again, and a grant that does
	// not validate is refused in every mode: it is a runner bug, not a host
	// limitation.
	allowReadFlag  = "--allow-read="
	allowWriteFlag = "--allow-write="
	// landlockOff runs the command without the policy and without a warning. It
	// is also what an invocation without the flag does, so a wrapper shipped in
	// an administrator's MCP image keeps the behaviour it was built with.
	landlockOff = "off"
	// exitPolicyFailure mirrors what a shell returns when it cannot execute a
	// command, so a fail-closed policy looks like a normal exec failure.
	exitPolicyFailure = 126
	// exitNotFound is what a shell returns for an unknown command.
	exitNotFound = 127
)

func main() {
	os.Exit(run())
}

const (
	// recorderCAEnv carries the recorder CA into the worker. When set, every
	// exec points the OpenSSL/curl/python bundle variables at a file that is the
	// system roots plus this CA: those variables replace the system store, and
	// the worker also reaches targets directly or through the egress SOCKS
	// listener, which present real certificates the recorder did not re-sign.
	recorderCAEnv = "ARTEX_RECORDER_CA"
	caBundlePath  = "/run/artex/ca-bundle.pem"
)

// systemCABundles lists distro trust-store locations in order of preference.
var systemCABundles = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/cert.pem",
}

func withRecorderCA(env []string) []string {
	ca := strings.TrimSpace(os.Getenv(recorderCAEnv))
	if ca == "" {
		return env
	}
	bundle, err := buildCombinedCA(ca, caBundlePath, systemCABundles)
	if err != nil {
		// Fall back to the recorder CA rather than losing intercepted TLS.
		fmt.Fprintf(os.Stderr, "artex-exec-wrap: combined CA bundle: %v; trusting only the recorder CA\n", err)
		bundle = ca
	}
	return overrideEnv(env, map[string]string{
		"SSL_CERT_FILE":       bundle,
		"CURL_CA_BUNDLE":      bundle,
		"REQUESTS_CA_BUNDLE":  bundle,
		"NODE_EXTRA_CA_CERTS": ca,
	})
}

// buildCombinedCA writes recorderCA appended to the first readable system
// bundle at out, and returns the path. It reuses an existing bundle that is at
// least as new as both inputs, so repeated execs do not rewrite the file.
func buildCombinedCA(recorderCA, out string, systemCandidates []string) (string, error) {
	caInfo, err := os.Stat(recorderCA)
	if err != nil {
		return "", fmt.Errorf("recorder CA: %w", err)
	}
	system, sysPath, sysInfo, err := firstSystemCA(systemCandidates)
	if err != nil {
		return "", err
	}
	if info, err := os.Stat(out); err == nil && !info.ModTime().Before(caInfo.ModTime()) && !info.ModTime().Before(sysInfo.ModTime()) {
		return out, nil
	}
	dir := filepath.Dir(out)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create %s: %w", dir, err)
	}
	f, err := os.CreateTemp(dir, ".ca-bundle-")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	cleanup := func() { _ = os.Remove(tmp) }
	if _, err := f.Write(system); err != nil {
		_ = f.Close()
		cleanup()
		return "", err
	}
	ca, err := os.ReadFile(recorderCA)
	if err != nil {
		_ = f.Close()
		cleanup()
		return "", err
	}
	if len(system) > 0 && system[len(system)-1] != '\n' {
		if _, err := f.Write([]byte("\n")); err != nil {
			_ = f.Close()
			cleanup()
			return "", err
		}
	}
	if _, err := f.Write(ca); err != nil {
		_ = f.Close()
		cleanup()
		return "", err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return "", err
	}
	if err := os.Chmod(tmp, 0o644); err != nil {
		cleanup()
		return "", err
	}
	if err := os.Rename(tmp, out); err != nil {
		cleanup()
		return "", fmt.Errorf("install combined CA from %s: %w", sysPath, err)
	}
	return out, nil
}

// firstSystemCA returns the first readable trust bundle and its metadata.
func firstSystemCA(candidates []string) ([]byte, string, os.FileInfo, error) {
	for _, p := range candidates {
		b, err := os.ReadFile(p)
		if err != nil || len(b) == 0 {
			continue
		}
		info, err := os.Stat(p)
		if err != nil {
			continue
		}
		return b, p, info, nil
	}
	return nil, "", nil, errors.New("no system CA bundle found")
}

// overrideEnv replaces the caEnvVars entries in env with values that point at
// the combined bundle, keeping every other variable untouched.
func overrideEnv(env []string, values map[string]string) []string {
	out := env[:0]
	for _, kv := range env {
		key, _, ok := strings.Cut(kv, "=")
		if ok {
			if _, replace := values[key]; replace {
				continue
			}
		}
		out = append(out, kv)
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, k+"="+values[k])
	}
	return out
}

func run() int {
	if len(os.Args) == 2 && os.Args[1] == "--init" {
		return runInit()
	}
	if len(os.Args) == 3 && os.Args[1] == "--kill-uid" {
		uid, err := strconv.Atoi(strings.TrimSpace(os.Args[2]))
		if err != nil || uid <= 0 || uid != os.Geteuid() {
			fmt.Fprintln(os.Stderr, "usage: artex-exec-wrap --kill-uid <uid>")
			return 2
		}
		if err := killUID(uid); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	if len(os.Args) > 1 && strings.HasPrefix(os.Args[1], "--lockdown=") {
		mode, grants, argv, err := parseLockdownArgs(os.Args[1:])
		if err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			return 2
		}
		return runLockdown(mode, grants, argv)
	}

	mode, grants, timeoutMS, argv, err := parseExecArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		fmt.Fprintln(os.Stderr, "usage: artex-exec-wrap ["+landlockFlag+"enforce|required|off] [--allow-read=<dir>|--allow-write=<dir>]... <timeout_ms> -- <argv...>")
		return 2
	}

	target := argv
	if mode == landlockEnforce || mode == landlockRequired {
		// Supervise this binary's lockdown stage instead of argv directly: it
		// applies the policy after the fork, then becomes the command through
		// exec, keeping both the process-group leadership and the domain.
		self, err := os.Executable()
		if err != nil {
			fmt.Fprintf(os.Stderr, "artex-exec-wrap: locate the wrapper: %v\n", err)
			return exitPolicyFailure
		}
		target = append([]string{self, "--lockdown=" + mode}, grantArgs(grants)...)
		target = append(append(target, "--"), argv...)
	}
	cmd := exec.Command(target[0], target[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = withRecorderCA(os.Environ())
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return exitNotFound
	}
	pgid := cmd.Process.Pid

	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)

	timer := time.NewTimer(time.Duration(timeoutMS) * time.Millisecond)
	defer timer.Stop()

	select {
	case err := <-waitCh:
		return exitCodeFrom(err)
	case <-timer.C:
		terminateGroup(pgid, waitCh, 5*time.Second)
		return 124
	case <-sigCh:
		terminateGroup(pgid, waitCh, 5*time.Second)
		return 143
	}
}

// runInit runs as PID 1 inside the worker container, reaping any orphaned
// children via Wait4(-1, WNOHANG) so zombies never accumulate or block Kill().
func runInit() int {
	chldCh := make(chan os.Signal, 16)
	termCh := make(chan os.Signal, 2)
	signal.Notify(chldCh, syscall.SIGCHLD)
	signal.Notify(termCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(chldCh)
	defer signal.Stop(termCh)

	reap := func() {
		for {
			var ws syscall.WaitStatus
			pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
			if pid <= 0 || err != nil {
				break
			}
		}
	}

	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-chldCh:
			reap()
		case <-ticker.C:
			reap()
		case <-termCh:
			reap()
			return 0
		}
	}
}

func terminateGroup(pgid int, waitCh <-chan error, grace time.Duration) {
	_ = syscall.Kill(-pgid, syscall.SIGTERM)
	select {
	case err := <-waitCh:
		_ = err
		return
	case <-time.After(grace):
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		err := <-waitCh
		_ = err
	}
}

// killUID scans /proc directly (never reading any agent-writable state) and
// terminates every non-zombie process belonging to targetUID except PID 1 and
// os.Getpid(). Sends SIGTERM, polls up to 2s, then loops SIGKILL until verified
// zero matching processes remain (exits 1 if any survive).
func killUID(targetUID int) error {
	self := os.Getpid()
	selfPGID := syscall.Getpgrp()

	pids, err := findProcessesByUID("/proc", targetUID, self)
	if err != nil {
		return err
	}
	if len(pids) == 0 {
		return nil
	}
	for _, pid := range pids {
		if pgid, err := syscall.Getpgid(pid); err == nil && pgid > 1 && pgid != selfPGID {
			_ = syscall.Kill(-pgid, syscall.SIGTERM)
		}
		_ = syscall.Kill(pid, syscall.SIGTERM)
	}

	// Poll up to 2s so cooperative processes exit cleanly while hostile trap '' TERM
	// daemons still get SIGKILLed and verified dead well within the 5s SLA.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		rem, err := findProcessesByUID("/proc", targetUID, self)
		if err != nil {
			return err
		}
		if len(rem) == 0 {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Escalate to SIGKILL in rounds to defeat fork/respawn loops.
	for round := 0; round < 20; round++ {
		rem, err := findProcessesByUID("/proc", targetUID, self)
		if err != nil {
			return err
		}
		if len(rem) == 0 {
			return nil
		}
		for _, pid := range rem {
			if pgid, err := syscall.Getpgid(pid); err == nil && pgid > 1 && pgid != selfPGID {
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
			}
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		time.Sleep(30 * time.Millisecond)
	}

	rem, err := findProcessesByUID("/proc", targetUID, self)
	if err != nil {
		return err
	}
	if len(rem) > 0 {
		return fmt.Errorf("kill-uid %d: surviving pids=%v", targetUID, rem)
	}
	return nil
}

// findProcessesByUID returns all non-zombie PIDs (excluding PID 1 and excludePID)
// whose /proc/<pid>/status Uid line contains targetUID.
func findProcessesByUID(procDir string, targetUID, excludePID int) ([]int, error) {
	entries, err := os.ReadDir(procDir)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || pid == excludePID {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(procDir, e.Name(), "status"))
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var state string
		var uids []string
		for _, line := range strings.Split(string(raw), "\n") {
			if value, ok := strings.CutPrefix(line, "State:"); ok {
				state = strings.TrimSpace(value)
			}
			if value, ok := strings.CutPrefix(line, "Uid:"); ok {
				uids = strings.Fields(value)
			}
		}
		if state == "" || len(uids) != 4 {
			return nil, fmt.Errorf("incomplete process status for pid %d", pid)
		}
		matched := false
		for _, value := range uids {
			uid, err := strconv.ParseUint(value, 10, 32)
			if err != nil {
				return nil, fmt.Errorf("invalid uid for pid %d: %w", pid, err)
			}
			if uid == uint64(targetUID) {
				matched = true
			}
		}
		if matched && state[0] != 'Z' && state[0] != 'X' {
			out = append(out, pid)
		}
	}
	return out, nil
}

// parseExecArgs parses the supervising invocation: the policy flag, the allow
// flags, the timeout and the argv after "--". A missing or invalid timeout keeps
// the historical default rather than failing the command. Without the policy
// flag the wrapper keeps the pre-Landlock behaviour, so an older caller (an
// administrator's MCP image, a hand-run wrapper) still works.
func parseExecArgs(args []string) (mode string, grants []landlock.Rule, timeoutMS int, argv []string, err error) {
	mode, grants, args, err = parseLeadingFlags(args)
	if err != nil {
		return "", nil, 0, nil, err
	}
	if len(args) < 3 || args[1] != "--" {
		return "", nil, 0, nil, errors.New("expected <timeout_ms> -- <argv...>")
	}
	timeoutMS, err = strconv.Atoi(args[0])
	if err != nil || timeoutMS <= 0 {
		timeoutMS = 600000
	}
	return mode, grants, timeoutMS, args[2:], nil
}

// parseLeadingFlags consumes the policy and allow flags that precede the
// timeout. A grant is validated here so an invalid one never reaches the
// lockdown stage.
func parseLeadingFlags(args []string) (mode string, grants []landlock.Rule, rest []string, err error) {
	mode = landlockOff
	for len(args) > 0 {
		arg := args[0]
		switch {
		case strings.HasPrefix(arg, landlockFlag):
			mode = strings.TrimSpace(strings.TrimPrefix(arg, landlockFlag))
			if mode != landlockEnforce && mode != landlockRequired && mode != landlockOff {
				return "", nil, nil, fmt.Errorf("invalid %s%s (want %s, %s or %s)", landlockFlag, mode, landlockEnforce, landlockRequired, landlockOff)
			}
		case strings.HasPrefix(arg, allowReadFlag):
			grant, err := grantRule(strings.TrimPrefix(arg, allowReadFlag), landlock.Read)
			if err != nil {
				return "", nil, nil, err
			}
			grants = append(grants, grant)
		case strings.HasPrefix(arg, allowWriteFlag):
			grant, err := grantRule(strings.TrimPrefix(arg, allowWriteFlag), landlock.Write)
			if err != nil {
				return "", nil, nil, err
			}
			grants = append(grants, grant)
		default:
			return mode, grants, args, nil
		}
		args = args[1:]
	}
	return mode, grants, args, nil
}

func grantRule(p string, access landlock.Access) (landlock.Rule, error) {
	clean, err := landlock.ValidateGrantPath(p)
	if err != nil {
		return landlock.Rule{}, err
	}
	return landlock.Rule{Path: clean, Access: access}, nil
}

// grantArgs re-emits validated grants for the lockdown stage.
func grantArgs(grants []landlock.Rule) []string {
	out := make([]string, 0, len(grants))
	for _, g := range grants {
		switch g.Access {
		case landlock.Read:
			out = append(out, allowReadFlag+g.Path)
		case landlock.Write:
			out = append(out, allowWriteFlag+g.Path)
		}
	}
	return out
}

// parseLockdownArgs parses `--lockdown=<mode> [--allow-...] -- <argv...>`.
func parseLockdownArgs(args []string) (mode string, grants []landlock.Rule, argv []string, err error) {
	if len(args) == 0 || !strings.HasPrefix(args[0], "--lockdown=") {
		return "", nil, nil, errors.New("expected --lockdown=<enforce|required>")
	}
	mode = strings.TrimPrefix(args[0], "--lockdown=")
	_, grants, rest, err := parseLeadingFlags(append([]string{}, args[1:]...))
	if err != nil {
		return "", nil, nil, err
	}
	if len(rest) < 2 || rest[0] != "--" {
		return "", nil, nil, errors.New("expected -- <argv...>")
	}
	return mode, grants, rest[1:], nil
}

// runLockdown applies the worker filesystem policy to this process and replaces
// it with argv. A kernel or runtime that cannot enforce the policy is not an
// error for the command: in enforce mode the command runs without the policy
// and the wrapper says so on stderr, so an older host keeps working and the
// operator still sees the degradation. Required mode and invalid grants
// fail closed.
func runLockdown(mode string, grants []landlock.Rule, argv []string) int {
	if mode != landlockEnforce && mode != landlockRequired {
		fmt.Fprintf(os.Stderr, "artex-exec-wrap: invalid --lockdown=%s (want %s or %s)\n", mode, landlockEnforce, landlockRequired)
		return 2
	}
	if len(argv) == 0 {
		fmt.Fprintln(os.Stderr, "usage: artex-exec-wrap --lockdown=<enforce|required> [--allow-read=<dir>|--allow-write=<dir>]... -- <argv...>")
		return 2
	}
	policy, err := landlock.WorkerPolicyWith(grants)
	if err != nil {
		// A grant the runner sent does not validate: refuse in every mode,
		// because the alternative is enforcing a policy nobody approved.
		fmt.Fprintf(os.Stderr, "artex-exec-wrap: %s: invalid filesystem grant: %v\n", landlock.RefusedNotice, err)
		return exitPolicyFailure
	}
	// Resolve before restricting so "command not found" is reported as such
	// rather than as a policy denial.
	path, err := exec.LookPath(argv[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return exitNotFound
	}
	// A Landlock policy belongs to the thread that applied it and becomes part
	// of the process at exec. Staying on this thread is what makes the command,
	// and every process it later starts, inherit the domain.
	runtime.LockOSThread()
	if err := landlock.Restrict(policy); err != nil {
		// A failed grant lookup (including a symlink) must never trigger
		// the optional mode's fallback to an unrestricted command.
		if len(grants) > 0 && !errors.Is(err, landlock.ErrUnsupported) {
			fmt.Fprintf(os.Stderr, "artex-exec-wrap: %s: invalid filesystem grant or policy failure: %v\n", landlock.RefusedNotice, err)
			return exitPolicyFailure
		}
		// Restrict applies nothing when it returns an error, so the command
		// below is either fully confined or fully unconfined, never half.
		fmt.Fprintln(os.Stderr, unenforceablePolicy(mode, err))
		if mode == landlockRequired {
			return exitPolicyFailure
		}
	}
	if err := syscall.Exec(path, argv, os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "artex-exec-wrap: exec %s: %v\n", path, err)
		return exitPolicyFailure
	}
	return 0
}

// unenforceablePolicy is the one line the wrapper prints when the kernel or
// runtime refused the policy. enforce keeps the command running (an older host
// or a runtime without Landlock must not break the task); required fails closed.
func unenforceablePolicy(mode string, err error) string {
	if mode == landlockRequired {
		return fmt.Sprintf("artex-exec-wrap: %s: cannot enforce the filesystem policy (%v). Set ARTEX_LANDLOCK=enforce to run unconfined where the kernel cannot enforce it, or off to disable the policy.", landlock.RefusedNotice, err)
	}
	return fmt.Sprintf("artex-exec-wrap: WARNING: %s (%v); the command runs without filesystem confinement. Set ARTEX_LANDLOCK=required to fail closed instead.", landlock.DegradedNotice, err)
}

func exitCodeFrom(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return 1
}
