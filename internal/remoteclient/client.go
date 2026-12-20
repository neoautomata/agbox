// Package remoteclient implements the in-VM agbox-remote CLI client.
//
// Security properties:
//   - The client reads stdin only with --stdin or --stdin-file so open agent pipes never hang.
//   - The client limits stdin to 256 KiB and exits with code 2 instead of truncating.
//   - The client polls done/ with readdir and opens resp/<id> only after completion.
//   - The client closes resp/<id> before it unlinks req/<id> so the bridge releases memory.
//   - SIGINT and SIGTERM unlink req/<id> to cancel active host and remote work at once.
package remoteclient

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"agbox/internal/remotebridge"
	"agbox/internal/remoteproto"

	"golang.org/x/sys/unix"
)

const maxExecTimeout = 24 * time.Hour

func writeText(w io.Writer, s string) {
	// Ignore best-effort CLI output errors because the client exits with a defined status code.
	_, _ = io.WriteString(w, s)
}

func writeTextf(w io.Writer, format string, args ...any) {
	// Ignore best-effort CLI output errors because the client exits with a defined status code.
	_, _ = fmt.Fprintf(w, format, args...)
}

func writeStream(w io.Writer, data []byte) {
	if len(data) == 0 {
		return
	}
	// Ignore best-effort stream forwarding errors because the client exits with the remote status code.
	_, _ = w.Write(data)
}

// RunOptions allows injecting I/O streams and bridge path for testing.
type RunOptions struct {
	BridgeDir string
	Stdin     io.Reader
	Stdout    io.Writer
	Stderr    io.Writer
	IsTTY     func() bool
}

type parsedArgs struct {
	CWD            string
	ExecTimeoutSec int
	Reason         string
	UseStdin       bool
	StdinFile      string
	Stream         bool
	Executable     string
	Args           []string
	ShowHelp       bool
}

func usageText() string {
	return `Usage: agbox-remote [options] [--] <EXECUTABLE> [ARG...]

Request a structured command on a pre-connected remote machine.

Options (must come before <EXECUTABLE>):
  --cwd <DIR>             Remote working directory (absolute path)
  --exec-timeout <DUR>    Remote execution timeout (seconds or Go duration, alias: --timeout)
  --reason "<TEXT>"       Short note for the host operator during review
  --stdin                 Read stdin from a pipe, heredoc, or file redirect (max 256 KiB)
  --stdin-file <PATH>     Read stdin from a regular file inside the sandbox (max 256 KiB)
  --stream                Stream stdin, stdout, and stderr in real time over pipes (no PTY)
  -h, --help              Show this help text and exit

Exit codes:
  0..255  Remote command exit code on completed runs
  124     Approved command timed out on the remote machine
  126     Command denied (or no host broker attached)
  130     SIGINT stopped the client
  143     SIGTERM stopped the client
  2       Local agbox-remote usage or input error
`
}

func parseArgs(args []string) (parsedArgs, error) {
	var opts parsedArgs
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			rest := args[i+1:]
			if len(rest) == 0 {
				return parsedArgs{}, errors.New("missing <EXECUTABLE> after '--'")
			}
			opts.Executable = rest[0]
			opts.Args = rest[1:]
			return validateParsed(opts)
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			opts.Executable = a
			opts.Args = args[i+1:]
			return validateParsed(opts)
		}
		if a == "-h" || a == "--help" {
			return parsedArgs{ShowHelp: true}, nil
		}
		if val, ok, err := takeFlag(args, &i, "--cwd"); ok {
			if err != nil {
				return parsedArgs{}, err
			}
			opts.CWD = val
			continue
		}
		if val, ok, err := takeFlag(args, &i, "--exec-timeout", "--timeout"); ok {
			if err != nil {
				return parsedArgs{}, err
			}
			d, pErr := remoteproto.ParseDurationOrSeconds(val)
			if pErr != nil {
				return parsedArgs{}, pErr
			}
			if d > maxExecTimeout {
				return parsedArgs{}, fmt.Errorf("--exec-timeout exceeds maximum %s", maxExecTimeout)
			}
			secs := int(d / time.Second)
			if secs < 1 {
				secs = 1
			}
			opts.ExecTimeoutSec = secs
			continue
		}
		if val, ok, err := takeFlag(args, &i, "--reason"); ok {
			if err != nil {
				return parsedArgs{}, err
			}
			opts.Reason = val
			continue
		}
		if val, ok, err := takeFlag(args, &i, "--stdin-file"); ok {
			if err != nil {
				return parsedArgs{}, err
			}
			opts.StdinFile = val
			continue
		}
		if a == "--stdin" {
			opts.UseStdin = true
			continue
		}
		if a == "--stream" {
			opts.Stream = true
			continue
		}
		return parsedArgs{}, fmt.Errorf("unknown option %q (pass '--' before an executable starting with '-')", a)
	}
	return parsedArgs{}, errors.New("missing <EXECUTABLE> (run 'agbox-remote --help')")
}

func takeFlag(args []string, idx *int, names ...string) (string, bool, error) {
	cur := args[*idx]
	for _, name := range names {
		if strings.HasPrefix(cur, name+"=") {
			return strings.TrimPrefix(cur, name+"="), true, nil
		}
		if cur == name {
			if *idx+1 >= len(args) {
				return "", true, fmt.Errorf("%s requires a value", name)
			}
			*idx++
			return args[*idx], true, nil
		}
	}
	return "", false, nil
}

func validateParsed(opts parsedArgs) (parsedArgs, error) {
	if opts.UseStdin && opts.StdinFile != "" {
		return parsedArgs{}, errors.New("cannot combine --stdin and --stdin-file")
	}
	if opts.Stream && opts.StdinFile != "" {
		return parsedArgs{}, errors.New("cannot combine --stream and --stdin-file")
	}
	if opts.Executable == "" {
		return parsedArgs{}, errors.New("executable must not be empty")
	}
	if strings.ContainsRune(opts.Executable, 0) {
		return parsedArgs{}, errors.New("executable contains NUL byte")
	}
	for _, a := range opts.Args {
		if strings.ContainsRune(a, 0) {
			return parsedArgs{}, errors.New("argument contains NUL byte")
		}
	}
	if strings.ContainsRune(opts.CWD, 0) {
		return parsedArgs{}, errors.New("cwd contains NUL byte")
	}
	return opts, nil
}

func isStdinTerminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok || f == nil {
		return false
	}
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}

type signalError struct {
	sig syscall.Signal
}

func (e signalError) Error() string {
	return fmt.Sprintf("signal %d stopped the client", int(e.sig))
}

func (e signalError) Unwrap() error {
	return context.Canceled
}

// WithSignalCancel returns a context whose cancellation carries exit code 128+sig.
func WithSignalCancel(parent context.Context, sig syscall.Signal) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(parent)
	return ctx, func() { cancel(signalError{sig: sig}) }
}

func cancelExitCode(ctx context.Context) int {
	var se signalError
	if errors.As(context.Cause(ctx), &se) {
		switch se.sig {
		case syscall.SIGTERM:
			return 143
		case syscall.SIGINT:
			return 130
		default:
			return 128 + int(se.sig)
		}
	}
	return 130
}

func readBoundedWithContext(ctx context.Context, r io.Reader, limit int64) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if f, ok := r.(*os.File); ok {
		return readFileBoundedWithContext(ctx, int(f.Fd()), limit)
	}
	type readResult struct {
		data []byte
		err  error
	}
	ch := make(chan readResult, 1)
	go func() {
		raw, err := io.ReadAll(io.LimitReader(r, limit))
		ch <- readResult{data: raw, err: err}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		return res.data, res.err
	}
}

func readFileBoundedWithContext(ctx context.Context, fd int, limit int64) ([]byte, error) {
	var out []byte
	chunk := make([]byte, 8192)
	for int64(len(out)) < limit {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		pfds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(pfds, 50)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return nil, err
		}
		if n == 0 {
			continue
		}
		if pfds[0].Revents&unix.POLLNVAL != 0 {
			return nil, syscall.EBADF
		}
		if pfds[0].Revents&unix.POLLERR != 0 && pfds[0].Revents&unix.POLLIN == 0 {
			return nil, syscall.EIO
		}
		rem := limit - int64(len(out))
		buf := chunk
		if int64(len(buf)) > rem {
			buf = buf[:rem]
		}
		rn, rErr := unix.Read(fd, buf)
		if rn > 0 {
			out = append(out, buf[:rn]...)
		}
		if rErr != nil {
			if errors.Is(rErr, unix.EINTR) || errors.Is(rErr, unix.EAGAIN) {
				continue
			}
			return nil, rErr
		}
		if rn == 0 {
			return out, nil
		}
	}
	return out, nil
}

func readBoundedStdin(ctx context.Context, opts parsedArgs, ro RunOptions) ([]byte, error) {
	if !opts.UseStdin && opts.StdinFile == "" {
		return nil, nil
	}
	if opts.StdinFile != "" {
		f, err := os.OpenFile(opts.StdinFile, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, fmt.Errorf("open --stdin-file %s: %w", opts.StdinFile, err)
		}
		defer func() {
			// Ignore close error on read-only stdin file.
			_ = f.Close()
		}()
		info, err := f.Stat()
		if err != nil {
			return nil, fmt.Errorf("stat --stdin-file %s: %w", opts.StdinFile, err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("--stdin-file %s must be a regular file", opts.StdinFile)
		}
		raw, err := readBoundedWithContext(ctx, f, remoteproto.MaxStdinBytes+1)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("read --stdin-file %s: %w", opts.StdinFile, err)
		}
		if len(raw) > remoteproto.MaxStdinBytes {
			return nil, fmt.Errorf("stdin exceeds %d bytes", remoteproto.MaxStdinBytes)
		}
		return raw, nil
	}

	isTTY := ro.IsTTY
	if isTTY == nil {
		isTTY = func() bool { return isStdinTerminal(ro.Stdin) }
	}
	if isTTY() {
		return nil, errors.New("--stdin requires piped or redirected input (not an interactive TTY)")
	}
	if ro.Stdin == nil {
		return nil, nil
	}
	raw, err := readBoundedWithContext(ctx, ro.Stdin, remoteproto.MaxStdinBytes+1)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("read stdin: %w", err)
	}
	if len(raw) > remoteproto.MaxStdinBytes {
		return nil, fmt.Errorf("stdin exceeds %d bytes", remoteproto.MaxStdinBytes)
	}
	return raw, nil
}

// Run executes the agbox-remote client workflow and returns the process exit code.
func Run(ctx context.Context, args []string, ro RunOptions) int {
	if ro.BridgeDir == "" {
		ro.BridgeDir = remotebridge.GuestMountPath
	}
	if ro.Stdout == nil {
		ro.Stdout = os.Stdout
	}
	if ro.Stderr == nil {
		ro.Stderr = os.Stderr
	}
	if ro.Stdin == nil {
		ro.Stdin = os.Stdin
	}

	parsed, err := parseArgs(args)
	if err != nil {
		writeTextf(ro.Stderr, "agbox-remote: %v\n", err)
		return remoteproto.LocalErrorExitCode
	}
	if parsed.ShowHelp {
		writeText(ro.Stdout, usageText())
		return 0
	}

	var stdinData []byte
	if !parsed.Stream {
		stdinData, err = readBoundedStdin(ctx, parsed, ro)
		if err != nil {
			if ctx.Err() != nil {
				return cancelExitCode(ctx)
			}
			writeTextf(ro.Stderr, "agbox-remote: %v\n", err)
			return remoteproto.LocalErrorExitCode
		}
	}
	if ctx.Err() != nil {
		return cancelExitCode(ctx)
	}

	greq := remoteproto.GuestRequest{
		Version:        remoteproto.ProtocolVersion,
		Executable:     parsed.Executable,
		Args:           parsed.Args,
		CWD:            parsed.CWD,
		ExecTimeoutSec: parsed.ExecTimeoutSec,
		Stream:         parsed.Stream,
		Reason:         parsed.Reason,
	}
	if len(stdinData) > 0 {
		greq.StdinB64 = base64.StdEncoding.EncodeToString(stdinData)
	}
	rawReq, err := json.Marshal(greq)
	if err != nil {
		writeTextf(ro.Stderr, "agbox-remote: encode request: %v\n", err)
		return remoteproto.LocalErrorExitCode
	}
	if len(rawReq) > remoteproto.MaxBridgeReqBytes {
		writeTextf(ro.Stderr, "agbox-remote: serialized request exceeds %d bytes\n", remoteproto.MaxBridgeReqBytes)
		return remoteproto.LocalErrorExitCode
	}

	slotID, err := remoteproto.RandomHex16()
	if err != nil {
		writeTextf(ro.Stderr, "%s\n", remoteproto.DenyErrorMessage)
		return remoteproto.DenyExitCode
	}

	reqPath := filepath.Join(ro.BridgeDir, "req", slotID)
	doneDir := filepath.Join(ro.BridgeDir, "done")
	streamDir := filepath.Join(ro.BridgeDir, "stream")
	respPath := filepath.Join(ro.BridgeDir, "resp", slotID)

	f, err := os.OpenFile(reqPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		writeTextf(ro.Stderr, "%s\n", remoteproto.DenyErrorMessage)
		return remoteproto.DenyExitCode
	}
	if _, wErr := f.Write(rawReq); wErr != nil {
		// Ignore close error because the request write already failed.
		_ = f.Close()
		// Ignore best-effort slot unlink error because the request write already failed.
		_ = os.Remove(reqPath)
		writeTextf(ro.Stderr, "%s\n", remoteproto.DenyErrorMessage)
		return remoteproto.DenyExitCode
	}
	if cErr := f.Close(); cErr != nil {
		// Ignore best-effort slot unlink error because the close already failed.
		_ = os.Remove(reqPath)
		writeTextf(ro.Stderr, "%s\n", remoteproto.DenyErrorMessage)
		return remoteproto.DenyExitCode
	}

	waitStreamDir := ""
	if parsed.Stream {
		waitStreamDir = streamDir
	}
	isStream, err := waitUntilReady(ctx, doneDir, waitStreamDir, slotID)
	if err != nil {
		// Ignore best-effort slot unlink error during wait cancellation or failure.
		_ = os.Remove(reqPath)
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			return cancelExitCode(ctx)
		}
		writeTextf(ro.Stderr, "%s\n", remoteproto.DenyErrorMessage)
		return remoteproto.DenyExitCode
	}

	if isStream {
		code := runStreamLoop(ctx, streamDir, slotID, parsed.Stream || parsed.UseStdin, ro)
		// Ignore best-effort slot unlink error because the bridge also reaps expired slots.
		_ = os.Remove(reqPath)
		return code
	}

	respBytes, err := readRespAndClose(respPath)
	// Ignore best-effort slot unlink error because the bridge also reaps expired slots.
	_ = os.Remove(reqPath)
	if err != nil {
		writeTextf(ro.Stderr, "%s\n", remoteproto.DenyErrorMessage)
		return remoteproto.DenyExitCode
	}

	var resp remoteproto.ExecResponse
	if err := json.Unmarshal(respBytes, &resp); err != nil {
		writeTextf(ro.Stderr, "%s\n", remoteproto.DenyErrorMessage)
		return remoteproto.DenyExitCode
	}

	return emitResponse(resp, ro.Stdout, ro.Stderr)
}

func waitUntilReady(ctx context.Context, doneDir, streamDir, slotID string) (bool, error) {
	start := time.Now()
	streamOutName := slotID + ".out"
	for {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		entries, err := os.ReadDir(doneDir)
		if err != nil {
			return false, err
		}
		for _, e := range entries {
			if e.Name() == slotID {
				return false, nil
			}
		}
		if streamDir != "" {
			if sEntries, sErr := os.ReadDir(streamDir); sErr == nil {
				for _, e := range sEntries {
					if e.Name() == streamOutName {
						return true, nil
					}
				}
			}
		}
		elapsed := time.Since(start)
		var sleep time.Duration
		switch {
		case elapsed < 100*time.Millisecond:
			sleep = 5 * time.Millisecond
		case elapsed < time.Second:
			sleep = 20 * time.Millisecond
		case elapsed < 10*time.Second:
			sleep = 100 * time.Millisecond
		default:
			sleep = 250 * time.Millisecond
		}
		timer := time.NewTimer(sleep)
		select {
		case <-ctx.Done():
			timer.Stop()
			return false, ctx.Err()
		case <-timer.C:
		}
	}
}

func runStreamLoop(ctx context.Context, streamDir, slotID string, pumpStdin bool, ro RunOptions) int {
	outPath := filepath.Join(streamDir, slotID+".out")
	inPath := filepath.Join(streamDir, slotID+".in")

	outFile, err := os.Open(outPath)
	if err != nil {
		writeTextf(ro.Stderr, "%s\n", remoteproto.DenyErrorMessage)
		return remoteproto.DenyExitCode
	}
	defer func() {
		// Ignore close error on read-only stream output file.
		_ = outFile.Close()
	}()

	stopCancel := make(chan struct{})
	defer close(stopCancel)
	go func() {
		select {
		case <-ctx.Done():
			// Ignore close error because cancellation interrupts the blocked stream read.
			_ = outFile.Close()
		case <-stopCancel:
		}
	}()

	if pumpStdin && ro.Stdin != nil {
		if inFile, iErr := os.OpenFile(inPath, os.O_WRONLY, 0); iErr == nil {
			go func() {
				defer func() {
					// Ignore close error on stream stdin file because the stream already ended.
					_ = inFile.Close()
				}()
				buf := make([]byte, 32*1024)
				for {
					n, rErr := ro.Stdin.Read(buf)
					if n > 0 {
						if _, wErr := inFile.Write(buf[:n]); wErr != nil {
							return
						}
					}
					if rErr != nil {
						return
					}
				}
			}()
		} else {
			writeTextf(ro.Stderr, "agbox-remote: failed to open stream stdin: %v\n", iErr)
		}
	} else if inFile, iErr := os.OpenFile(inPath, os.O_WRONLY, 0); iErr == nil {
		// Send immediate EOF when no stdin is piped so remote commands reading stdin do not hang.
		// Ignore close error because the empty open/close only triggers FUSE Release EOF.
		_ = inFile.Close()
	}

	outReader := bufio.NewReaderSize(outFile, 64*1024)
	for {
		ft, payload, err := remotebridge.ReadStreamFrame(outReader)
		if err != nil {
			if ctx.Err() != nil {
				return cancelExitCode(ctx)
			}
			writeTextf(ro.Stderr, "%s\n", remoteproto.DenyErrorMessage)
			return remoteproto.DenyExitCode
		}
		switch ft {
		case remotebridge.StreamFrameStdout:
			writeStream(ro.Stdout, payload)
		case remotebridge.StreamFrameStderr:
			writeStream(ro.Stderr, payload)
		case remotebridge.StreamFrameExit:
			var exitPayload remoteproto.ExecExitPayload
			if err := json.Unmarshal(payload, &exitPayload); err != nil {
				writeTextf(ro.Stderr, "%s\n", remoteproto.DenyErrorMessage)
				return remoteproto.DenyExitCode
			}
			return emitStreamExit(exitPayload, ro.Stderr)
		}
	}
}

func emitStreamExit(ep remoteproto.ExecExitPayload, stderr io.Writer) int {
	switch ep.Status {
	case remoteproto.StatusDenied:
		if ep.OperatorNote != "" {
			writeTextf(stderr, "%s (operator note: %s)\n", remoteproto.DenyErrorMessage, remoteproto.SanitizeLine(ep.OperatorNote))
		} else {
			writeTextf(stderr, "%s\n", remoteproto.DenyErrorMessage)
		}
		return remoteproto.DenyExitCode
	case remoteproto.StatusTimeout:
		writeTextf(stderr, "agbox-remote: remote command timed out after %ds\n", ep.TimeoutSec)
		return remoteproto.TimeoutExitCode
	default:
		if ep.Truncated {
			writeTextf(stderr, "agbox-remote: stream stopped because the command exceeded the byte cap\n")
		}
		if ep.ExitCode < 0 || ep.ExitCode > 255 {
			return 1
		}
		return ep.ExitCode
	}
}

func readRespAndClose(respPath string) ([]byte, error) {
	f, err := os.Open(respPath)
	if err != nil {
		return nil, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, remoteproto.PostAuthMaxFrameBytes+1))
	closeErr := f.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if len(raw) > remoteproto.PostAuthMaxFrameBytes {
		return nil, fmt.Errorf("response exceeds %d bytes", remoteproto.PostAuthMaxFrameBytes)
	}
	return raw, nil
}

func emitResponse(resp remoteproto.ExecResponse, stdout, stderr io.Writer) int {
	switch resp.Status {
	case remoteproto.StatusDenied:
		if resp.OperatorNote != "" {
			note := remoteproto.SanitizeLine(resp.OperatorNote)
			writeTextf(stderr, "%s (operator note: %s)\n", remoteproto.DenyErrorMessage, note)
		} else {
			writeTextf(stderr, "%s\n", remoteproto.DenyErrorMessage)
		}
		return remoteproto.DenyExitCode

	case remoteproto.StatusTimeout:
		outBytes, err := decodeStream(resp.StdoutB64)
		if err != nil {
			writeText(stderr, "agbox-remote: response stdout contains invalid base64\n")
			return remoteproto.DenyExitCode
		}
		errBytes, err := decodeStream(resp.StderrB64)
		if err != nil {
			writeText(stderr, "agbox-remote: response stderr contains invalid base64\n")
			return remoteproto.DenyExitCode
		}
		writeStream(stdout, outBytes)
		writeStream(stderr, errBytes)
		if resp.TimeoutSec > 0 {
			writeTextf(stderr, "agbox-remote: remote command timed out after %ds\n", resp.TimeoutSec)
		} else {
			writeText(stderr, "agbox-remote: remote command timed out\n")
		}
		emitResponseNotes(resp, stderr)
		return remoteproto.TimeoutExitCode

	case remoteproto.StatusCompleted:
		outBytes, err := decodeStream(resp.StdoutB64)
		if err != nil {
			writeText(stderr, "agbox-remote: response stdout contains invalid base64\n")
			return remoteproto.DenyExitCode
		}
		errBytes, err := decodeStream(resp.StderrB64)
		if err != nil {
			writeText(stderr, "agbox-remote: response stderr contains invalid base64\n")
			return remoteproto.DenyExitCode
		}
		writeStream(stdout, outBytes)
		writeStream(stderr, errBytes)
		emitResponseNotes(resp, stderr)
		code := resp.ExitCode
		if code < 0 || code > 255 {
			code = 1
		}
		return code

	default:
		writeTextf(stderr, "%s\n", remoteproto.DenyErrorMessage)
		return remoteproto.DenyExitCode
	}
}

func emitResponseNotes(resp remoteproto.ExecResponse, stderr io.Writer) {
	if resp.StdoutTruncated {
		writeText(stderr, "[agbox-remote] NOTE: the remote daemon truncated stdout at the configured output limit.\n")
	}
	if resp.StderrTruncated {
		writeText(stderr, "[agbox-remote] NOTE: the remote daemon truncated stderr at the configured output limit.\n")
	}
	if resp.RedactedCount > 0 {
		writeTextf(stderr, "[agbox-remote] NOTE: the host broker redacted %d secret pattern(s).\n", resp.RedactedCount)
	}
	if resp.DroppedOutput {
		writeText(stderr, "[agbox-remote] NOTE: the operator dropped command output.\n")
	}
}

func decodeStream(b64 string) ([]byte, error) {
	if b64 == "" {
		return nil, nil
	}
	return base64.StdEncoding.DecodeString(b64)
}

// RunMain is the production entrypoint for /usr/local/bin/agbox-remote and agbox __guest-remote.
func RunMain(args []string) int {
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	go func() {
		select {
		case sig := <-sigCh:
			if s, ok := sig.(syscall.Signal); ok {
				cancel(signalError{sig: s})
			} else {
				cancel(context.Canceled)
			}
		case <-ctx.Done():
		}
	}()
	bridgeDir := strings.TrimSpace(os.Getenv("AGBOX_REMOTE_DIR"))
	if bridgeDir == "" {
		bridgeDir = remotebridge.GuestMountPath
	}
	return Run(ctx, args, RunOptions{
		BridgeDir: bridgeDir,
		Stdin:     os.Stdin,
		Stdout:    os.Stdout,
		Stderr:    os.Stderr,
	})
}
