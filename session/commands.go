package session

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"honeypot/models"
	"honeypot/translations"

	"math/rand/v2"
)

// ShellState holds per-session state. Each SSH session gets its own
// instance with an independent filesystem clone and process table.
type ShellState struct {
	CWD        string
	FS         *models.FSEntry
	User       string
	Hostname   string
	Processes  *ProcessTable
	LogCh      chan<- models.SessionLog
	SessionID  string
	IP         string
	TTY        string
	ShellPID   int
	SSHSession *models.SSHSession
	// FSBytesWritten tracks the total bytes of file content written to
	// the virtual filesystem during this session. Write commands check
	// this against models.MaxFSWriteBytes before creating content.
	FSBytesWritten int64
	// StdinPipe holds the output of the previous pipeline stage. It is
	// empty for the first command in a pipeline and set automatically by
	// Execute when processing pipes.
	StdinPipe string
	// InPipeline is true when the current command is part of a multi-stage
	// pipeline. Commands like ls use this to switch to one-per-line output,
	// matching real shell behaviour where ls detects a non-TTY stdout.
	InPipeline bool
}

// SendLog sends a log entry through the session's log channel.
// This is used for real-time per-command logging. Use RecordCommand
// to also store the command output and duration in the session document.
func (s *ShellState) SendLog(command string) {
	if s.LogCh == nil {
		return
	}
	s.LogCh <- models.SessionLog{
		Timestamp: time.Now().UTC(),
		SessionID: models.StringPtr(s.SessionID),
		IP:        s.IP,
		Username:  s.User,
		Command:   command,
	}
}

// RecordCommand records a command, its output, and execution duration in
// the session document. Lifecycle events (prefixed with "<") are skipped.
func (s *ShellState) RecordCommand(command, output string, durationMs int64) {
	if s.SSHSession != nil && !strings.HasPrefix(command, "<") {
		s.SSHSession.AddCommand(command, output, durationMs)
	}
}

// Prompt returns the shell prompt reflecting the current directory.
func (s *ShellState) Prompt() string {
	dir := s.CWD
	if dir == "/root" {
		dir = "~"
	} else if strings.HasPrefix(dir, "/root/") {
		dir = "~/" + strings.TrimPrefix(dir, "/root/")
	}
	hostname := s.Hostname
	if hostname == "" {
		hostname = "mx1"
	}
	return fmt.Sprintf("root@%s:%s# ", hostname, dir)
}

// CommandHandler is a function that handles a shell command.
type CommandHandler func(args []string, state *ShellState) string

// CommandEntry pairs a handler with a simulated latency range. When the
// command executes, a random delay between MinDelay and MaxDelay is
// applied to mimic realistic execution times and make the honeypot
// harder to fingerprint.
type CommandEntry struct {
	Handler  CommandHandler
	MinDelay time.Duration
	MaxDelay time.Duration
}

// PipelineOverheadMin is the minimum extra delay added per pipeline stage
// to simulate pipe IPC overhead.
const PipelineOverheadMin = 1 * time.Millisecond

// PipelineOverheadMax is the maximum extra delay added per pipeline stage.
const PipelineOverheadMax = 3 * time.Millisecond

// SchedulerSpikeChance is the reciprocal probability of a scheduling spike.
// On average, 1 in SchedulerSpikeChance commands will experience an extra
// delay simulating a kernel scheduler or background daemon hiccup.
const SchedulerSpikeChance = 50

// SchedulerSpikeMin is the minimum extra delay for a scheduling spike.
const SchedulerSpikeMin = 50 * time.Millisecond

// SchedulerSpikeMax is the maximum extra delay for a scheduling spike.
const SchedulerSpikeMax = 150 * time.Millisecond

// ErrorDelayMin is the minimum delay for error paths (command not found,
// permission denied, no such file). Real shells still take a few ms to
// search PATH and report failure.
const ErrorDelayMin = 2 * time.Millisecond

// ErrorDelayMax is the maximum delay for error paths.
const ErrorDelayMax = 4 * time.Millisecond

// DisableLatency disables simulated command latency. This is set to true
// during tests to avoid unnecessary delays.
var DisableLatency bool

// commandRegistry maps command names to their entries.
var commandRegistry map[string]CommandEntry

func init() {
	commandRegistry = map[string]CommandEntry{
		// Trivial commands: 2-6ms
		"whoami":   {staticCmd("root"), 2 * time.Millisecond, 6 * time.Millisecond},
		"id":       {staticCmd("uid=0(root) gid=0(root) groups=0(root)"), 2 * time.Millisecond, 6 * time.Millisecond},
		"hostname": {cmdHostname, 2 * time.Millisecond, 6 * time.Millisecond},
		"arch":     {staticCmd("x86_64"), 2 * time.Millisecond, 6 * time.Millisecond},
		"echo":     {cmdEcho, 2 * time.Millisecond, 6 * time.Millisecond},
		"pwd":      {cmdPwd, 2 * time.Millisecond, 6 * time.Millisecond},
		"history":  {cmdHistory, 2 * time.Millisecond, 6 * time.Millisecond},

		// Filesystem commands: 1-5ms
		"ls":  {cmdLs, 1 * time.Millisecond, 5 * time.Millisecond},
		"cat": {cmdCat, 1 * time.Millisecond, 5 * time.Millisecond},
		"cd":  {cmdCd, 1 * time.Millisecond, 5 * time.Millisecond},

		// System info: 1-5ms
		"uname":  {cmdUname, 1 * time.Millisecond, 5 * time.Millisecond},
		"date":   {cmdDate, 1 * time.Millisecond, 5 * time.Millisecond},
		"uptime": {staticCmd(" 09:44:12 up 247 days,  6:18,  1 user,  load average: 0.12, 0.08, 0.03"), 1 * time.Millisecond, 5 * time.Millisecond},
		"free": {staticCmd("               total        used        free      shared  buff/cache   available\n" +
			"Mem:            62Gi       4.2Gi        45Gi       128Mi        12Gi        56Gi\n" +
			"Swap:          2.0Gi         0B       2.0Gi"), 1 * time.Millisecond, 5 * time.Millisecond},
		"df": {staticCmd("Filesystem      Size  Used Avail Use% Mounted on\n" +
			"/dev/sda2       931G   48G  836G   6% /\n" +
			"tmpfs            32G     0   32G   0% /dev/shm\n" +
			"tmpfs            13G  1.4M   13G   1% /run\n" +
			"/dev/sda1       512M   78M  435M  16% /boot\n" +
			"tmpfs           6.3G   12K  6.3G   1% /run/user/0"), 1 * time.Millisecond, 5 * time.Millisecond},
		"env": {cmdEnv, 1 * time.Millisecond, 5 * time.Millisecond},
		"lscpu": {staticCmd("Architecture:          x86_64\n" +
			"  CPU op-mode(s):      32-bit, 64-bit\n" +
			"  Byte Order:          Little Endian\n" +
			"CPU(s):                16\n" +
			"  On-line CPU(s) list: 0-15\n" +
			"  Vendor ID:           GenuineIntel\n" +
			"  Model name:          Intel(R) Xeon(R) CPU E5-2620 v4 @ 2.10GHz\n" +
			"  CPU family:          6\n" +
			"  Model:               79\n" +
			"  Thread(s) per core:  2\n" +
			"  Core(s) per socket:  8\n" +
			"  Socket(s):           1\n" +
			"  Stepping:            1\n" +
			"  CPU(s) scaling MHz:  100%\n" +
			"  CPU max MHz:         3000.0000\n" +
			"  CPU min MHz:         1200.0000\n" +
			"  BogoMIPS:            4199.98\n" +
			"Caches (sum of all):\n" +
			"  L1d:                 256 KiB (8 instances)\n" +
			"  L1i:                 256 KiB (8 instances)\n" +
			"  L2:                  2 MiB (8 instances)\n" +
			"  L3:                  20 MiB (1 instance)"), 1 * time.Millisecond, 5 * time.Millisecond},
		"lsblk": {staticCmd("NAME   MAJ:MIN RM   SIZE RO TYPE MOUNTPOINTS\n" +
			"sda      8:0    0 931.5G  0 disk\n" +
			"├─sda1   8:1    0   512M  0 part /boot\n" +
			"└─sda2   8:2    0   931G  0 part /"), 1 * time.Millisecond, 5 * time.Millisecond},

		// Process table: 5-20ms
		"ps": {cmdPs, 5 * time.Millisecond, 20 * time.Millisecond},
		"w":  {cmdW, 5 * time.Millisecond, 20 * time.Millisecond},

		// Text processing: 2-8ms
		"grep": {cmdGrep, 2 * time.Millisecond, 8 * time.Millisecond},
		"head": {cmdHead, 2 * time.Millisecond, 8 * time.Millisecond},
		"tail": {cmdTail, 2 * time.Millisecond, 8 * time.Millisecond},
		"wc":   {cmdWc, 2 * time.Millisecond, 8 * time.Millisecond},
		"sort": {cmdSort, 2 * time.Millisecond, 8 * time.Millisecond},
		"uniq": {cmdUniq, 2 * time.Millisecond, 8 * time.Millisecond},
		"awk":  {cmdAwk, 2 * time.Millisecond, 8 * time.Millisecond},

		// Network info: 2-10ms
		"ifconfig": {staticCmd("eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n" +
			"        inet 10.0.1.25  netmask 255.255.255.0  broadcast 10.0.1.255\n" +
			"        inet6 fe80::d6ae:52ff:fe4a:1c38  prefixlen 64  scopeid 0x20<link>\n" +
			"        ether d4:ae:52:4a:1c:38  txqueuelen 1000  (Ethernet)\n" +
			"        RX packets 89421053  bytes 71284631052 (66.3 GiB)\n" +
			"        TX packets 42819410  bytes 38412994128 (35.7 GiB)"), 2 * time.Millisecond, 10 * time.Millisecond},
		"ip": {cmdIp, 2 * time.Millisecond, 10 * time.Millisecond},

		// Path search: 2-8ms
		"whereis": {cmdWhereis, 2 * time.Millisecond, 8 * time.Millisecond},
		"which":   {cmdWhich, 2 * time.Millisecond, 8 * time.Millisecond},
		"type":    {cmdType, 2 * time.Millisecond, 8 * time.Millisecond},

		// Network ops (real HTTP download): 5-20ms added after network latency
		"wget": {cmdWget, 5 * time.Millisecond, 20 * time.Millisecond},
		"curl": {cmdCurl, 5 * time.Millisecond, 20 * time.Millisecond},

		// Filesystem write commands: 1-5ms
		"mkdir": {cmdMkdir, 1 * time.Millisecond, 5 * time.Millisecond},
		"touch": {cmdTouch, 1 * time.Millisecond, 5 * time.Millisecond},
		"rm":    {cmdRm, 1 * time.Millisecond, 5 * time.Millisecond},
		"rmdir": {cmdRmdir, 1 * time.Millisecond, 5 * time.Millisecond},
		"mv":    {cmdMv, 1 * time.Millisecond, 5 * time.Millisecond},
		"cp":    {cmdCp, 1 * time.Millisecond, 5 * time.Millisecond},
	}
}

// MaxCommandLength is the maximum number of bytes accepted for a single
// command line. Lines longer than this are rejected, matching the behaviour
// of real shells that cap ARG_MAX.
const MaxCommandLength = 64 * 1024

// MaxPipelineStages is the maximum number of commands that can be chained
// together with pipes. Exceeding this limit returns an error similar to
// what bash produces when the process limit is hit.
const MaxPipelineStages = 12

// Execute parses and runs a command line, supporting semicolons (;),
// logical AND (&&), and pipes (|). The full command line is what callers
// log, so chained commands appear naturally in session logs.
func Execute(cmdLine string, state *ShellState) string {
	cmdLine = strings.TrimSpace(cmdLine)
	if cmdLine == "" {
		return ""
	}

	if len(cmdLine) > MaxCommandLength {
		return translations.T("cmd.not_found", cmdLine[:20]+"...")
	}

	// First split on command separators (; and &&).
	segments := splitCommandChain(cmdLine)

	var outputs []string
	for _, seg := range segments {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		out := executePipeline(seg, state)
		if out != "" {
			outputs = append(outputs, out)
		}
	}
	return strings.Join(outputs, "\n")
}

// executePipeline runs a single pipeline (possibly just one command).
func executePipeline(cmdLine string, state *ShellState) string {
	stages := splitPipeline(cmdLine)

	if len(stages) > MaxPipelineStages {
		return translations.T("cmd.pipe_limit", MaxPipelineStages)
	}

	isPipeline := len(stages) > 1
	state.InPipeline = isPipeline

	var output string
	for i, stage := range stages {
		stage = strings.TrimSpace(stage)
		if stage == "" {
			continue
		}
		if i == 0 {
			state.StdinPipe = ""
		} else {
			state.StdinPipe = output
		}
		output = executeOne(stage, state)
	}
	// Clear pipeline state so it doesn't leak into subsequent commands.
	state.StdinPipe = ""
	state.InPipeline = false
	return output
}

// splitCommandChain splits a command line on unquoted ; and && operators.
// Double semicolons (;;) are not split. || is not treated as a separator
// (it has no meaningful difference from ; in a honeypot without exit codes).
func splitCommandChain(cmdLine string) []string {
	var segments []string
	var current strings.Builder
	inSingle := false
	inDouble := false

	for i := 0; i < len(cmdLine); i++ {
		ch := cmdLine[i]
		switch {
		case ch == '\'' && !inDouble:
			inSingle = !inSingle
			current.WriteByte(ch)
		case ch == '"' && !inSingle:
			inDouble = !inDouble
			current.WriteByte(ch)
		case ch == ';' && !inSingle && !inDouble:
			// Don't split on ;; — treat as literal.
			if i+1 < len(cmdLine) && cmdLine[i+1] == ';' {
				current.WriteByte(';')
				current.WriteByte(';')
				i++
			} else {
				segments = append(segments, current.String())
				current.Reset()
			}
		case ch == '&' && !inSingle && !inDouble:
			// Split on && (logical AND). Single & is kept as literal.
			if i+1 < len(cmdLine) && cmdLine[i+1] == '&' {
				segments = append(segments, current.String())
				current.Reset()
				i++ // skip the second &
			} else {
				current.WriteByte(ch)
			}
		default:
			current.WriteByte(ch)
		}
	}
	segments = append(segments, current.String())
	return segments
}

// splitPipeline splits a command line on single unquoted pipe characters.
// Double pipes (||) and pipes inside quotes are not treated as operators.
func splitPipeline(cmdLine string) []string {
	var stages []string
	var current strings.Builder
	inSingle := false
	inDouble := false

	for i := 0; i < len(cmdLine); i++ {
		ch := cmdLine[i]
		switch {
		case ch == '\'' && !inDouble:
			inSingle = !inSingle
			current.WriteByte(ch)
		case ch == '"' && !inSingle:
			inDouble = !inDouble
			current.WriteByte(ch)
		case ch == '|' && !inSingle && !inDouble:
			// Don't split on || (logical OR) — treat as literal.
			if i+1 < len(cmdLine) && cmdLine[i+1] == '|' {
				current.WriteByte('|')
				current.WriteByte('|')
				i++ // skip the second |
			} else {
				stages = append(stages, current.String())
				current.Reset()
			}
		default:
			current.WriteByte(ch)
		}
	}
	stages = append(stages, current.String())
	return stages
}

// splitArgs splits a command line into tokens, respecting single and double
// quotes. Quotes are preserved in the tokens so that commands like awk can
// detect and strip them. Unquoted tokens are split on whitespace.
func splitArgs(cmdLine string) []string {
	var args []string
	var current strings.Builder
	inSingle := false
	inDouble := false

	for i := 0; i < len(cmdLine); i++ {
		ch := cmdLine[i]
		switch {
		case ch == '\'' && !inDouble:
			inSingle = !inSingle
			current.WriteByte(ch)
		case ch == '"' && !inSingle:
			inDouble = !inDouble
			current.WriteByte(ch)
		case (ch == ' ' || ch == '\t') && !inSingle && !inDouble:
			if current.Len() > 0 {
				args = append(args, current.String())
				current.Reset()
			}
		default:
			current.WriteByte(ch)
		}
	}
	if current.Len() > 0 {
		args = append(args, current.String())
	}
	return args
}

// simulateDelay sleeps for a random duration between min and max, plus
// pipeline overhead when state.InPipeline is true. Skipped when
// DisableLatency is true (e.g. during tests).
func simulateDelay(entry CommandEntry, state *ShellState) {
	if DisableLatency {
		return
	}
	delay := entry.MinDelay
	if entry.MaxDelay > entry.MinDelay {
		delay += time.Duration(rand.Int64N(int64(entry.MaxDelay - entry.MinDelay)))
	}
	if state.InPipeline {
		delay += PipelineOverheadMin + time.Duration(rand.Int64N(int64(PipelineOverheadMax-PipelineOverheadMin)))
	}
	// ~1 in 50 commands gets a scheduling spike (context switch / daemon hiccup).
	if rand.IntN(SchedulerSpikeChance) == 0 {
		delay += SchedulerSpikeMin + time.Duration(rand.Int64N(int64(SchedulerSpikeMax-SchedulerSpikeMin)))
	}
	if delay > 0 {
		time.Sleep(delay)
	}
}

// simulateErrorDelay adds a small delay for error paths (command not found,
// permission denied, etc.) so they don't respond in 0ms.
func simulateErrorDelay() {
	if DisableLatency {
		return
	}
	delay := ErrorDelayMin + time.Duration(rand.Int64N(int64(ErrorDelayMax-ErrorDelayMin)))
	time.Sleep(delay)
}

// executeOne runs a single (non-piped) command.
func executeOne(cmdLine string, state *ShellState) string {
	parts := splitArgs(cmdLine)
	if len(parts) == 0 {
		return ""
	}
	name := parts[0]
	args := parts[1:]

	// Path-based invocation (e.g. /usr/bin/ls, ./ls).
	if strings.Contains(name, "/") {
		fsEntry := models.Resolve(state.FS, state.CWD, name)
		if fsEntry == nil {
			simulateErrorDelay()
			return translations.T("cmd.no_such_file", name)
		}
		if fsEntry.IsDir {
			simulateErrorDelay()
			return translations.T("cmd.is_directory", name)
		}
		base := path.Base(name)
		cmdEntry, ok := commandRegistry[base]
		if !ok {
			simulateErrorDelay()
			return translations.T("cmd.permission_denied", name)
		}
		result := cmdEntry.Handler(args, state)
		simulateDelay(cmdEntry, state)
		return result
	}

	cmdEntry, ok := commandRegistry[name]
	if !ok {
		simulateErrorDelay()
		return translations.T("cmd.not_found", name)
	}
	result := cmdEntry.Handler(args, state)
	simulateDelay(cmdEntry, state)
	return result
}

// staticCmd returns a handler that always outputs the same string.
func staticCmd(output string) CommandHandler {
	return func(args []string, state *ShellState) string {
		return output
	}
}

// currentModTime returns a modtime string matching the format used in the FS.
func currentModTime() string {
	return time.Now().UTC().Format("Jan  2 15:04")
}

func cmdMkdir(args []string, state *ShellState) string {
	mkdirP := false
	var targets []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			if strings.Contains(a, "p") {
				mkdirP = true
			}
			continue
		}
		targets = append(targets, a)
	}
	if len(targets) == 0 {
		return "mkdir: missing operand"
	}

	var errors []string
	for _, target := range targets {
		if mkdirP {
			if err := mkdirAll(state, target); err != "" {
				errors = append(errors, err)
			}
		} else {
			parent, base := models.ResolveParent(state.FS, state.CWD, target)
			if parent == nil || !parent.IsDir {
				errors = append(errors, translations.T("cmd.mkdir_no_parent", target))
				continue
			}
			if _, exists := parent.Children[base]; exists {
				errors = append(errors, translations.T("cmd.mkdir_exists", target))
				continue
			}
			parent.AddChild(models.Dir(base, "drwxr-xr-x", currentModTime()))
		}
	}
	return strings.Join(errors, "\n")
}

// mkdirAll creates a directory and all necessary parents (mkdir -p).
func mkdirAll(state *ShellState, target string) string {
	abs := target
	if !strings.HasPrefix(abs, "/") {
		abs = path.Join(state.CWD, abs)
	}
	abs = path.Clean(abs)
	if abs == "/" {
		return ""
	}

	parts := strings.Split(strings.TrimPrefix(abs, "/"), "/")
	cur := state.FS
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		child, ok := cur.Children[p]
		if ok {
			if !child.IsDir {
				return translations.T("cmd.mkdir_not_dir", target)
			}
			cur = child
		} else {
			newDir := models.Dir(p, "drwxr-xr-x", currentModTime())
			cur.AddChild(newDir)
			cur = newDir
		}
	}
	return ""
}

func cmdTouch(args []string, state *ShellState) string {
	var targets []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		targets = append(targets, a)
	}
	if len(targets) == 0 {
		return "touch: missing file operand"
	}

	var errors []string
	for _, target := range targets {
		existing := models.Resolve(state.FS, state.CWD, target)
		if existing != nil {
			// File/dir exists — just update modtime.
			existing.ModTime = currentModTime()
			continue
		}
		parent, base := models.ResolveParent(state.FS, state.CWD, target)
		if parent == nil || !parent.IsDir {
			errors = append(errors, fmt.Sprintf("touch: cannot touch '%s': No such file or directory", target))
			continue
		}
		parent.AddChild(models.EmptyFile(base, "-rw-r--r--", currentModTime()))
	}
	return strings.Join(errors, "\n")
}

func cmdRm(args []string, state *ShellState) string {
	recursive := false
	force := false
	var targets []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			if strings.Contains(a, "r") || strings.Contains(a, "R") {
				recursive = true
			}
			if strings.Contains(a, "f") {
				force = true
			}
			continue
		}
		targets = append(targets, a)
	}
	if len(targets) == 0 {
		if force {
			return ""
		}
		return "rm: missing operand"
	}

	var errors []string
	for _, target := range targets {
		// Refuse to rm /.
		cleanTarget := target
		if !strings.HasPrefix(cleanTarget, "/") {
			cleanTarget = path.Join(state.CWD, cleanTarget)
		}
		cleanTarget = path.Clean(cleanTarget)
		if cleanTarget == "/" {
			errors = append(errors, translations.T("cmd.rm_root"))
			continue
		}

		entry := models.Resolve(state.FS, state.CWD, target)
		if entry == nil {
			if !force {
				errors = append(errors, translations.T("cmd.rm_no_file", target))
			}
			continue
		}
		if entry.IsDir && !recursive {
			errors = append(errors, translations.T("cmd.rm_is_dir", target))
			continue
		}
		parent, base := models.ResolveParent(state.FS, state.CWD, target)
		if parent != nil {
			parent.RemoveChild(base)
		}
	}
	return strings.Join(errors, "\n")
}

func cmdRmdir(args []string, state *ShellState) string {
	var targets []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		targets = append(targets, a)
	}
	if len(targets) == 0 {
		return "rmdir: missing operand"
	}

	var errors []string
	for _, target := range targets {
		entry := models.Resolve(state.FS, state.CWD, target)
		if entry == nil {
			errors = append(errors, translations.T("cmd.rmdir_no_file", target))
			continue
		}
		if !entry.IsDir {
			errors = append(errors, translations.T("cmd.rmdir_not_dir", target))
			continue
		}
		if len(entry.Children) > 0 {
			errors = append(errors, translations.T("cmd.rmdir_not_empty", target))
			continue
		}
		parent, base := models.ResolveParent(state.FS, state.CWD, target)
		if parent != nil {
			parent.RemoveChild(base)
		}
	}
	return strings.Join(errors, "\n")
}

func cmdMv(args []string, state *ShellState) string {
	var targets []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		targets = append(targets, a)
	}
	if len(targets) == 0 {
		return translations.T("cmd.mv_missing_operand")
	}
	if len(targets) == 1 {
		return translations.T("cmd.mv_missing_dest", targets[0])
	}

	src := targets[0]
	dst := targets[len(targets)-1]

	srcEntry := models.Resolve(state.FS, state.CWD, src)
	if srcEntry == nil {
		return fmt.Sprintf("mv: %s", translations.T("cmd.stat_no_file", src))
	}

	// Refuse to move root.
	srcAbs := src
	if !strings.HasPrefix(srcAbs, "/") {
		srcAbs = path.Join(state.CWD, srcAbs)
	}
	if path.Clean(srcAbs) == "/" {
		return "mv: cannot move '/'"
	}

	// Check if destination is an existing directory — move into it.
	dstEntry := models.Resolve(state.FS, state.CWD, dst)
	if dstEntry != nil && dstEntry.IsDir {
		// Move srcEntry into dstEntry.
		srcParent, srcBase := models.ResolveParent(state.FS, state.CWD, src)
		if srcParent != nil {
			srcParent.RemoveChild(srcBase)
		}
		dstEntry.AddChild(srcEntry)
		return ""
	}

	// Otherwise rename: remove from old parent, add to new parent with new name.
	srcParent, srcBase := models.ResolveParent(state.FS, state.CWD, src)
	dstParent, dstBase := models.ResolveParent(state.FS, state.CWD, dst)
	if dstParent == nil || !dstParent.IsDir {
		return fmt.Sprintf("mv: cannot move '%s' to '%s': No such file or directory", src, dst)
	}
	if srcParent != nil {
		srcParent.RemoveChild(srcBase)
	}
	srcEntry.Name = dstBase
	dstParent.AddChild(srcEntry)
	return ""
}

func cmdCp(args []string, state *ShellState) string {
	recursive := false
	var targets []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			if strings.Contains(a, "r") || strings.Contains(a, "R") || strings.Contains(a, "a") {
				recursive = true
			}
			continue
		}
		targets = append(targets, a)
	}
	if len(targets) == 0 {
		return translations.T("cmd.cp_missing_operand")
	}
	if len(targets) == 1 {
		return translations.T("cmd.cp_missing_dest", targets[0])
	}

	src := targets[0]
	dst := targets[len(targets)-1]

	srcEntry := models.Resolve(state.FS, state.CWD, src)
	if srcEntry == nil {
		return fmt.Sprintf("cp: %s", translations.T("cmd.stat_no_file", src))
	}
	if srcEntry.IsDir && !recursive {
		return translations.T("cmd.cp_omit_dir", src)
	}

	// Check budget.
	contentSize := int64(estimateFSSize(srcEntry))
	if state.FSBytesWritten+contentSize > int64(models.MaxFSWriteBytes) {
		return translations.T("cmd.fs_full", "cp")
	}

	clone := models.CloneFS(srcEntry)

	dstEntry := models.Resolve(state.FS, state.CWD, dst)
	if dstEntry != nil && dstEntry.IsDir {
		// Copy into existing directory.
		clone.Name = srcEntry.Name
		dstEntry.AddChild(clone)
		state.FSBytesWritten += contentSize
		return ""
	}

	// Copy to new name.
	dstParent, dstBase := models.ResolveParent(state.FS, state.CWD, dst)
	if dstParent == nil || !dstParent.IsDir {
		return fmt.Sprintf("cp: cannot create regular file '%s': No such file or directory", dst)
	}
	clone.Name = dstBase
	dstParent.AddChild(clone)
	state.FSBytesWritten += contentSize
	return ""
}

// estimateFSSize returns a rough byte estimate for an FSEntry tree.
func estimateFSSize(e *models.FSEntry) int {
	size := len(e.Content)
	if e.IsDir {
		for _, c := range e.Children {
			size += estimateFSSize(c)
		}
	}
	return size
}

// --- Command implementations ---

func cmdLs(args []string, state *ShellState) string {
	showAll := false
	longFmt := false
	var target string

	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			if strings.Contains(a, "a") {
				showAll = true
			}
			if strings.Contains(a, "l") {
				longFmt = true
			}
		} else {
			target = a
		}
	}

	entry := models.Resolve(state.FS, state.CWD, target)
	if entry == nil {
		path := target
		if path == "" {
			path = state.CWD
		}
		return fmt.Sprintf("ls: cannot access '%s': No such file or directory", path)
	}

	out := models.FormatLS(entry, showAll, longFmt)
	// When piped, ls outputs one entry per line (real ls detects non-TTY stdout).
	if state.InPipeline && !longFmt && entry.IsDir {
		out = models.FormatLSOneLine(entry, showAll)
	}
	return out
}

func cmdCat(args []string, state *ShellState) string {
	if len(args) == 0 {
		// No file args — read from stdin pipe (like real cat).
		return strings.TrimRight(state.StdinPipe, "\n")
	}

	var outputs []string
	for _, path := range args {
		if strings.HasPrefix(path, "-") {
			continue
		}
		entry := models.Resolve(state.FS, state.CWD, path)
		if entry == nil {
			outputs = append(outputs, fmt.Sprintf("cat: %s: No such file or directory", path))
			continue
		}
		if entry.IsDir {
			outputs = append(outputs, fmt.Sprintf("cat: %s: Is a directory", path))
			continue
		}
		// Check read permission (simulate shadow being root-only).
		if strings.Contains(path, "shadow") && state.User != "root" {
			outputs = append(outputs, fmt.Sprintf("cat: %s: Permission denied", path))
			continue
		}
		outputs = append(outputs, strings.TrimRight(entry.Content, "\n"))
	}
	return strings.Join(outputs, "\n")
}

func cmdCd(args []string, state *ShellState) string {
	target := "/root"
	if len(args) > 0 {
		target = args[0]
		if target == "~" {
			target = "/root"
		} else if strings.HasPrefix(target, "~/") {
			target = "/root/" + strings.TrimPrefix(target, "~/")
		}
	}

	entry := models.Resolve(state.FS, state.CWD, target)
	if entry == nil {
		return fmt.Sprintf("-bash: cd: %s: No such file or directory", args[0])
	}
	if !entry.IsDir {
		return fmt.Sprintf("-bash: cd: %s: Not a directory", args[0])
	}

	// Rebuild the absolute path by walking up the parent chain.
	state.CWD = resolvePath(state.CWD, target)
	return ""
}

// resolvePath computes the canonical absolute path.
func resolvePath(cwd, target string) string {
	if target == "" {
		return cwd
	}
	var abs string
	if strings.HasPrefix(target, "/") {
		abs = target
	} else {
		abs = cwd + "/" + target
	}

	parts := strings.Split(abs, "/")
	var stack []string
	for _, p := range parts {
		switch p {
		case "", ".":
			continue
		case "..":
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		default:
			stack = append(stack, p)
		}
	}
	if len(stack) == 0 {
		return "/"
	}
	return "/" + strings.Join(stack, "/")
}

func cmdPwd(args []string, state *ShellState) string {
	return state.CWD
}

func cmdEcho(args []string, state *ShellState) string {
	return strings.Join(args, " ")
}

func cmdUname(args []string, state *ShellState) string {
	hostname := state.Hostname
	if hostname == "" {
		hostname = "mx1"
	}
	if len(args) == 0 {
		return "Linux"
	}

	// Real uname outputs fields in a fixed order regardless of flag order.
	// Collect which fields are requested, then output them in order.
	// On Debian coreutils, the canonical order is: s n r v m p i o.
	type unameFields struct {
		s, n, r, v, m, p, i, o bool
	}
	var f unameFields
	for _, arg := range args {
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		for _, ch := range arg[1:] {
			switch ch {
			case 'a':
				f.s, f.n, f.r, f.v, f.m, f.p, f.i, f.o = true, true, true, true, true, true, true, true
			case 's':
				f.s = true
			case 'n':
				f.n = true
			case 'r':
				f.r = true
			case 'v':
				f.v = true
			case 'm':
				f.m = true
			case 'p':
				f.p = true
			case 'i':
				f.i = true
			case 'o':
				f.o = true
			default:
				return fmt.Sprintf("uname: invalid option -- '%c'\nTry 'uname --help' for more information.", ch)
			}
		}
	}

	// If no recognized flags were set, default to -s.
	if !f.s && !f.n && !f.r && !f.v && !f.m && !f.p && !f.i && !f.o {
		return "Linux"
	}

	var parts []string
	if f.s {
		parts = append(parts, "Linux")
	}
	if f.n {
		parts = append(parts, hostname)
	}
	if f.r {
		parts = append(parts, "6.1.0-26-amd64")
	}
	if f.v {
		parts = append(parts, "#1 SMP PREEMPT_DYNAMIC Debian 6.1.112-1 (2024-09-30)")
	}
	if f.m {
		parts = append(parts, "x86_64")
	}
	// On Debian coreutils, -p and -i return "unknown" for x86_64.
	if f.p {
		parts = append(parts, "unknown")
	}
	if f.i {
		parts = append(parts, "unknown")
	}
	if f.o {
		parts = append(parts, "GNU/Linux")
	}
	return strings.Join(parts, " ")
}

func cmdPs(args []string, state *ShellState) string {
	if state.Processes == nil {
		return ""
	}
	full := false
	for _, a := range args {
		if strings.Contains(a, "aux") || strings.Contains(a, "ef") {
			full = true
			break
		}
	}
	// Temporarily add a "ps" process so it shows up in its own output.
	cmdName := "ps"
	if full {
		cmdName = "ps aux"
	}
	pid, err := state.Processes.Add(state.User, state.TTY, "R+", "09:44", cmdName)
	if err == nil {
		defer state.Processes.Remove(pid)
	}
	return state.Processes.FormatPS(full)
}

func cmdW(args []string, state *ShellState) string {
	if state.Processes == nil {
		return ""
	}
	return state.Processes.FormatW()
}

func cmdHostname(args []string, state *ShellState) string {
	hostname := state.Hostname
	if hostname == "" {
		hostname = "mx1"
	}
	return hostname
}

func cmdDate(args []string, state *ShellState) string {
	return time.Now().UTC().Format("Mon 02 Jan 2006 03:04:05 PM MST")
}

func cmdEnv(args []string, state *ShellState) string {
	hostname := state.Hostname
	if hostname == "" {
		hostname = "mx1"
	}
	return fmt.Sprintf("SHELL=/bin/bash\n"+
		"PWD=%s\n"+
		"LOGNAME=root\n"+
		"HOME=/root\n"+
		"LANG=en_US.UTF-8\n"+
		"HOSTNAME=%s\n"+
		"TERM=xterm-256color\n"+
		"USER=root\n"+
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", state.CWD, hostname)
}

func cmdIp(args []string, state *ShellState) string {
	if len(args) == 0 {
		return "Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\nObject not specified."
	}
	switch args[0] {
	case "a", "addr":
		return "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n" +
			"    inet 127.0.0.1/8 scope host lo\n" +
			"2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n" +
			"    inet 10.0.1.25/24 brd 10.0.1.255 scope global dynamic eth0"
	case "r", "route":
		return "default via 10.0.1.1 dev eth0 proto dhcp src 10.0.1.25 metric 100\n" +
			"10.0.1.0/24 dev eth0 proto kernel scope link src 10.0.1.25 metric 100"
	case "link":
		return "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\n" +
			"    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n" +
			"2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP mode DEFAULT group default qlen 1000\n" +
			"    link/ether d4:ae:52:4a:1c:38 brd ff:ff:ff:ff:ff:ff"
	default:
		return fmt.Sprintf("Object \"%s\" is unknown, try \"ip help\".", args[0])
	}
}

// cmdHistory reads command history from /root/.bash_history in the virtual FS.
func cmdHistory(args []string, state *ShellState) string {
	entry := models.Resolve(state.FS, "/", "/root/.bash_history")
	if entry == nil || entry.Content == "" {
		return ""
	}
	lines := strings.Split(strings.TrimRight(entry.Content, "\n"), "\n")
	var out []string
	for i, line := range lines {
		out = append(out, fmt.Sprintf("    %d  %s", i+1, line))
	}
	return strings.Join(out, "\n")
}

// whereisBinDirs lists the directories whereis searches for binaries.
var whereisBinDirs = []string{
	"/usr/bin", "/usr/sbin", "/bin", "/sbin",
	"/usr/local/bin", "/usr/local/sbin",
}

func cmdWhereis(args []string, state *ShellState) string {
	if len(args) == 0 {
		return translations.T("cmd.whereis_no_name")
	}

	var results []string
	for _, name := range args {
		if strings.HasPrefix(name, "-") {
			continue
		}
		var found []string
		for _, dir := range whereisBinDirs {
			entry := models.Resolve(state.FS, "/", dir+"/"+name)
			if entry != nil && !entry.IsDir {
				found = append(found, dir+"/"+name)
			}
		}
		results = append(results, name+": "+strings.Join(found, " "))
	}
	return strings.Join(results, "\n")
}

func cmdWhich(args []string, state *ShellState) string {
	if len(args) == 0 {
		return ""
	}

	var results []string
	for _, name := range args {
		if strings.HasPrefix(name, "-") {
			continue
		}
		found := false
		for _, dir := range whereisBinDirs {
			entry := models.Resolve(state.FS, "/", dir+"/"+name)
			if entry != nil && !entry.IsDir {
				results = append(results, dir+"/"+name)
				found = true
				break
			}
		}
		if !found {
			results = append(results, fmt.Sprintf("%s not found", name))
		}
	}
	return strings.Join(results, "\n")
}

func cmdType(args []string, state *ShellState) string {
	if len(args) == 0 {
		return ""
	}

	// Bash builtins that type should recognize.
	builtins := map[string]bool{
		"cd": true, "echo": true, "pwd": true, "exit": true,
		"logout": true, "history": true, "type": true,
	}

	var results []string
	for _, name := range args {
		if builtins[name] {
			results = append(results, fmt.Sprintf("%s is a shell builtin", name))
			continue
		}
		found := false
		for _, dir := range whereisBinDirs {
			entry := models.Resolve(state.FS, "/", dir+"/"+name)
			if entry != nil && !entry.IsDir {
				results = append(results, fmt.Sprintf("%s is %s/%s", name, dir, name))
				found = true
				break
			}
		}
		if !found {
			results = append(results, translations.T("cmd.not_found", name))
		}
	}
	return strings.Join(results, "\n")
}

// DownloadTimeout is the maximum duration for an HTTP download.
const DownloadTimeout = 10 * time.Second

// wgetUserAgent matches the wget version shipped with Debian 12.
const wgetUserAgent = "Wget/1.21.3"

// curlUserAgent matches the curl version shipped with Debian 12.
const curlUserAgent = "curl/7.88.1"

// downloadResult holds the outcome of an HTTP download.
type downloadResult struct {
	body       []byte
	statusCode int
	statusText string
	resolvedIP string
	contentLen int64
	err        error
}

// downloadURL performs an HTTP GET with security limits.
// maxBytes caps the response body to prevent memory exhaustion.
func downloadURL(rawURL, userAgent string, maxBytes int64) *downloadResult {
	result := &downloadResult{}

	parsed, err := url.Parse(rawURL)
	if err != nil {
		result.err = err
		return result
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		result.err = fmt.Errorf("unsupported protocol scheme %q", parsed.Scheme)
		return result
	}

	// Resolve the hostname to show a realistic IP in output.
	host := parsed.Hostname()
	ips, err := net.LookupHost(host)
	if err != nil {
		result.err = err
		return result
	}
	if len(ips) > 0 {
		result.resolvedIP = ips[0]
	}

	client := &http.Client{
		Timeout: DownloadTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		result.err = err
		return result
	}
	req.Header.Set("User-Agent", userAgent)

	resp, err := client.Do(req)
	if err != nil {
		result.err = err
		return result
	}
	defer resp.Body.Close()

	result.statusCode = resp.StatusCode
	result.statusText = resp.Status
	result.contentLen = resp.ContentLength

	// Read body up to maxBytes + 1 to detect overflow.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		result.err = err
		return result
	}
	if int64(len(body)) > maxBytes {
		body = body[:maxBytes]
	}
	result.body = body
	return result
}

// outputFilename derives a filename from a URL path.
// Returns "index.html" for empty or root paths.
func outputFilename(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "index.html"
	}
	base := path.Base(parsed.Path)
	if base == "" || base == "/" || base == "." {
		return "index.html"
	}
	return base
}

// writeDownloadToFS writes downloaded content to the virtual filesystem.
// Returns an error message if the write fails, or empty string on success.
func writeDownloadToFS(content []byte, filePath string, state *ShellState) string {
	contentSize := int64(len(content))
	if state.FSBytesWritten+contentSize > int64(models.MaxFSWriteBytes) {
		return translations.T("cmd.fs_full", "wget")
	}

	parent, base := models.ResolveParent(state.FS, state.CWD, filePath)
	if parent == nil || !parent.IsDir {
		return fmt.Sprintf("No such file or directory: '%s'", filePath)
	}

	// Overwrite if file already exists.
	if existing, ok := parent.Children[base]; ok && !existing.IsDir {
		parent.RemoveChild(base)
	}

	parent.AddChild(&models.FSEntry{
		Name:    base,
		Perm:    "-rw-r--r--",
		Owner:   "root",
		Group:   "root",
		Content: string(content),
		Size:    len(content),
		ModTime: currentModTime(),
	})
	state.FSBytesWritten += contentSize
	return ""
}

// formatSize returns a human-readable size string like wget/curl produce.
func formatSize(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1fK", float64(n)/1024)
	case n < 1024*1024*1024:
		return fmt.Sprintf("%.1fM", float64(n)/(1024*1024))
	default:
		return fmt.Sprintf("%.1fG", float64(n)/(1024*1024*1024))
	}
}

func cmdWget(args []string, state *ShellState) string {
	if len(args) == 0 {
		return translations.T("cmd.wget_no_url")
	}

	// Parse flags.
	quiet := false
	var outputPath string
	var rawURL string

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-O" && i+1 < len(args):
			i++
			outputPath = args[i]
		case strings.HasPrefix(a, "-O"):
			// -Ofile or -O- (stdout)
			outputPath = a[2:]
		case a == "--no-check-certificate", a == "--quiet",
			a == "--no-verbose", a == "-N", a == "--timestamping":
			// Silently ignored flags.
			if a == "--quiet" {
				quiet = true
			}
		case strings.HasPrefix(a, "-P") || strings.HasPrefix(a, "--directory-prefix"):
			// Ignore directory prefix flag (and its value if separate).
			if a == "-P" || a == "--directory-prefix" {
				if i+1 < len(args) {
					i++
				}
			}
		case strings.HasPrefix(a, "--"):
			// Unknown long flags — silently skip.
		case strings.HasPrefix(a, "-"):
			// Parse combined short flags like -qO-, -nv, -qNO-.
			rest := a[1:]
			for len(rest) > 0 {
				ch := rest[0]
				rest = rest[1:]
				switch ch {
				case 'q':
					quiet = true
				case 'O':
					// Everything after O is the filename (e.g., -qO- → "-").
					if len(rest) > 0 {
						outputPath = rest
					} else if i+1 < len(args) {
						i++
						outputPath = args[i]
					}
					rest = "" // O consumes the rest
				case 'P':
					if len(rest) > 0 {
						rest = "" // consume prefix dir
					} else if i+1 < len(args) {
						i++
					}
				default:
					// n, v, N, etc. — silently ignored
				}
			}
		default:
			rawURL = a
		}
	}

	if rawURL == "" {
		return translations.T("cmd.wget_no_url")
	}

	ts := time.Now().UTC().Format("2006-01-02 15:04:05")

	// Determine remaining budget.
	remaining := int64(models.MaxFSWriteBytes) - state.FSBytesWritten
	if remaining <= 0 {
		return fmt.Sprintf("--%s--  %s\n%s", ts, rawURL,
			translations.T("cmd.fs_full", "wget"))
	}

	// Perform real download.
	result := downloadURL(rawURL, wgetUserAgent, remaining)

	// Determine output filename and stdout mode.
	toStdout := outputPath == "-"
	filename := outputFilename(rawURL)
	if outputPath != "" && outputPath != "-" {
		filename = outputPath
	}

	// Parse host for output.
	parsed, _ := url.Parse(rawURL)
	host := ""
	if parsed != nil {
		host = parsed.Hostname()
	}

	if result.err != nil {
		// Connection/DNS failure.
		return fmt.Sprintf("--%s--  %s\nResolving %s (%s)... %s\nwget: unable to resolve host address '%s'",
			ts, rawURL, host, host,
			translations.T("cmd.download_dns_fail"), host)
	}

	if result.statusCode < 200 || result.statusCode >= 300 {
		// HTTP error.
		var lines []string
		lines = append(lines, fmt.Sprintf("--%s--  %s", ts, rawURL))
		lines = append(lines, fmt.Sprintf("Resolving %s (%s)... %s", host, host, result.resolvedIP))
		port := "80"
		if parsed != nil && parsed.Scheme == "https" {
			port = "443"
		}
		lines = append(lines, fmt.Sprintf("Connecting to %s (%s)|%s|:%s... connected.", host, host, result.resolvedIP, port))
		lines = append(lines, fmt.Sprintf("HTTP request sent, awaiting response... %s", result.statusText))
		lines = append(lines, fmt.Sprintf("%s", translations.T("cmd.wget_error", result.statusCode, http.StatusText(result.statusCode))))
		return strings.Join(lines, "\n")
	}

	// Check budget before writing.
	if state.FSBytesWritten+int64(len(result.body)) > int64(models.MaxFSWriteBytes) {
		return translations.T("cmd.fs_full", "wget")
	}

	// Success — write to virtual FS (even for stdout mode, to capture the payload).
	if writeErr := writeDownloadToFS(result.body, filename, state); writeErr != "" {
		return writeErr
	}

	// stdout mode (-O -): return raw content for piping.
	if toStdout {
		if quiet {
			return string(result.body)
		}
		// wget -O - without -q still prints progress to stderr; content goes to stdout.
		// In our model output == stdout, so return the content.
		return string(result.body)
	}

	if quiet {
		return ""
	}

	// Build realistic wget success output.
	size := int64(len(result.body))
	port := "80"
	if parsed != nil && parsed.Scheme == "https" {
		port = "443"
	}

	var lines []string
	lines = append(lines, fmt.Sprintf("--%s--  %s", ts, rawURL))
	lines = append(lines, fmt.Sprintf("Resolving %s (%s)... %s", host, host, result.resolvedIP))
	lines = append(lines, fmt.Sprintf("Connecting to %s (%s)|%s|:%s... connected.", host, host, result.resolvedIP, port))
	lines = append(lines, fmt.Sprintf("HTTP request sent, awaiting response... %s", result.statusText))
	lines = append(lines, fmt.Sprintf("Length: %d (%s) [application/octet-stream]", size, formatSize(size)))
	lines = append(lines, fmt.Sprintf("Saving to: '%s'", path.Base(filename)))
	lines = append(lines, "")
	lines = append(lines, fmt.Sprintf("     '%s' saved [%d/%d]", path.Base(filename), size, size))
	return strings.Join(lines, "\n")
}

func cmdCurl(args []string, state *ShellState) string {
	if len(args) == 0 {
		return translations.T("cmd.curl_no_url")
	}

	// Parse flags.
	silent := false
	failSilent := false
	var outputPath string
	useRemoteName := false
	var rawURL string

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-o" && i+1 < len(args):
			i++
			outputPath = args[i]
		case strings.HasPrefix(a, "-o") && len(a) > 2:
			outputPath = a[2:]
		case a == "-O":
			useRemoteName = true
		case a == "-k", a == "--insecure", a == "-L", a == "--location",
			a == "--compressed", a == "-S", a == "--show-error":
			// Silently ignored.
		case strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--"):
			// Parse combined short flags like -fsSL, -sO.
			for _, ch := range a[1:] {
				switch ch {
				case 's':
					silent = true
				case 'f':
					failSilent = true
				case 'O':
					useRemoteName = true
				case 'L', 'S', 'k':
					// ignored
				}
			}
		case strings.HasPrefix(a, "--"):
			// Unknown long flags — skip.
		default:
			rawURL = a
		}
	}

	if rawURL == "" {
		return translations.T("cmd.curl_no_url")
	}

	// Determine remaining budget.
	remaining := int64(models.MaxFSWriteBytes) - state.FSBytesWritten
	if remaining <= 0 {
		return translations.T("cmd.fs_full", "curl")
	}

	// Perform real download.
	result := downloadURL(rawURL, curlUserAgent, remaining)

	parsed, _ := url.Parse(rawURL)
	host := ""
	if parsed != nil {
		host = parsed.Hostname()
	}

	if result.err != nil {
		if failSilent {
			return ""
		}
		return fmt.Sprintf("curl: (6) Could not resolve host: %s", host)
	}

	if result.statusCode < 200 || result.statusCode >= 300 {
		if failSilent {
			return ""
		}
		return fmt.Sprintf("curl: (22) The requested URL returned error: %s", result.statusText)
	}

	// Determine output filename and stdout mode.
	// curl without -o/-O outputs to stdout (critical for `curl url | sh` pattern).
	toStdout := !useRemoteName && outputPath == ""
	filename := outputFilename(rawURL)
	if outputPath != "" {
		filename = outputPath
	}

	// Check budget before writing.
	if state.FSBytesWritten+int64(len(result.body)) > int64(models.MaxFSWriteBytes) {
		return translations.T("cmd.fs_full", "curl")
	}

	// Always write to virtual FS to capture the payload, even in stdout mode.
	if writeErr := writeDownloadToFS(result.body, filename, state); writeErr != "" {
		return writeErr
	}

	// stdout mode: return raw content for piping.
	if toStdout {
		return string(result.body)
	}

	if silent {
		return ""
	}

	// Realistic curl progress output (only for -o/-O file saves).
	size := int64(len(result.body))
	return fmt.Sprintf("  %% Total    %% Received %% Xferd  Average Speed   Time    Time     Time  Current\n"+
		"                                 Dload  Upload   Total   Spent    Left  Speed\n"+
		"100 %5s  100 %5s    0     0  %5s      0 --:--:-- --:--:-- --:--:-- %5s",
		formatSize(size), formatSize(size), formatSize(size), formatSize(size))
}

// --- Pipe-aware command implementations ---

func cmdGrep(args []string, state *ShellState) string {
	if len(args) == 0 {
		return "Usage: grep [OPTION]... PATTERNS [FILE]..."
	}

	// Parse flags.
	invert := false
	ignoreCase := false
	countOnly := false
	lineNumbers := false
	var pattern string
	var files []string

	for _, a := range args {
		if strings.HasPrefix(a, "-") && pattern == "" {
			for _, ch := range a[1:] {
				switch ch {
				case 'v':
					invert = true
				case 'i':
					ignoreCase = true
				case 'c':
					countOnly = true
				case 'n':
					lineNumbers = true
				}
			}
		} else if pattern == "" {
			pattern = a
		} else {
			files = append(files, a)
		}
	}

	if pattern == "" {
		return "Usage: grep [OPTION]... PATTERNS [FILE]..."
	}

	// Determine input: files or stdin pipe.
	var input string
	var errors []string
	if len(files) > 0 {
		var parts []string
		for _, f := range files {
			entry := models.Resolve(state.FS, state.CWD, f)
			if entry == nil {
				errors = append(errors, fmt.Sprintf("grep: %s: No such file or directory", f))
				continue
			}
			if entry.IsDir {
				errors = append(errors, fmt.Sprintf("grep: %s: Is a directory", f))
				continue
			}
			parts = append(parts, strings.TrimRight(entry.Content, "\n"))
		}
		input = strings.Join(parts, "\n")
	} else {
		input = state.StdinPipe
	}

	// If we only got errors and no actual content, return the errors.
	if input == "" && len(errors) > 0 {
		return strings.Join(errors, "\n")
	}
	if input == "" {
		return ""
	}

	if ignoreCase {
		pattern = strings.ToLower(pattern)
	}

	lines := strings.Split(strings.TrimRight(input, "\n"), "\n")
	var matches []string
	count := 0
	for i, line := range lines {
		compareLine := line
		if ignoreCase {
			compareLine = strings.ToLower(line)
		}
		matched := strings.Contains(compareLine, pattern)
		if invert {
			matched = !matched
		}
		if matched {
			count++
			if !countOnly {
				if lineNumbers {
					matches = append(matches, fmt.Sprintf("%d:%s", i+1, line))
				} else {
					matches = append(matches, line)
				}
			}
		}
	}

	// Prepend any file errors.
	var result []string
	result = append(result, errors...)
	if countOnly {
		result = append(result, fmt.Sprintf("%d", count))
	} else {
		result = append(result, matches...)
	}
	return strings.Join(result, "\n")
}

func cmdHead(args []string, state *ShellState) string {
	n := 10
	var files []string
	for i := 0; i < len(args); i++ {
		if args[i] == "-n" && i+1 < len(args) {
			fmt.Sscanf(args[i+1], "%d", &n)
			i++
		} else if strings.HasPrefix(args[i], "-") && !strings.HasPrefix(args[i], "--") {
			fmt.Sscanf(args[i][1:], "%d", &n)
		} else if !strings.HasPrefix(args[i], "-") {
			files = append(files, args[i])
		}
	}
	if n < 0 {
		n = 0
	}

	var input string
	if len(files) > 0 {
		var parts []string
		for _, f := range files {
			entry := models.Resolve(state.FS, state.CWD, f)
			if entry == nil {
				parts = append(parts, fmt.Sprintf("head: cannot open '%s' for reading: No such file or directory", f))
				continue
			}
			parts = append(parts, entry.Content)
		}
		input = strings.Join(parts, "\n")
	} else {
		input = state.StdinPipe
	}

	if input == "" {
		return ""
	}

	lines := strings.Split(strings.TrimRight(input, "\n"), "\n")
	if n > len(lines) {
		n = len(lines)
	}
	return strings.Join(lines[:n], "\n")
}

func cmdTail(args []string, state *ShellState) string {
	n := 10
	var files []string
	for i := 0; i < len(args); i++ {
		if args[i] == "-n" && i+1 < len(args) {
			fmt.Sscanf(args[i+1], "%d", &n)
			i++
		} else if strings.HasPrefix(args[i], "-") && !strings.HasPrefix(args[i], "--") {
			fmt.Sscanf(args[i][1:], "%d", &n)
		} else if !strings.HasPrefix(args[i], "-") {
			files = append(files, args[i])
		}
	}
	if n < 0 {
		n = 0
	}

	var input string
	if len(files) > 0 {
		var parts []string
		for _, f := range files {
			entry := models.Resolve(state.FS, state.CWD, f)
			if entry == nil {
				parts = append(parts, fmt.Sprintf("tail: cannot open '%s' for reading: No such file or directory", f))
				continue
			}
			parts = append(parts, entry.Content)
		}
		input = strings.Join(parts, "\n")
	} else {
		input = state.StdinPipe
	}

	if input == "" {
		return ""
	}

	lines := strings.Split(strings.TrimRight(input, "\n"), "\n")
	if n > len(lines) {
		n = len(lines)
	}
	return strings.Join(lines[len(lines)-n:], "\n")
}

func cmdWc(args []string, state *ShellState) string {
	linesOnly := false
	wordsOnly := false
	bytesOnly := false
	var files []string

	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			for _, ch := range a[1:] {
				switch ch {
				case 'l':
					linesOnly = true
				case 'w':
					wordsOnly = true
				case 'c':
					bytesOnly = true
				}
			}
		} else {
			files = append(files, a)
		}
	}

	var input string
	if len(files) > 0 {
		var parts []string
		for _, f := range files {
			entry := models.Resolve(state.FS, state.CWD, f)
			if entry == nil {
				parts = append(parts, fmt.Sprintf("wc: %s: No such file or directory", f))
				continue
			}
			if entry.IsDir {
				parts = append(parts, fmt.Sprintf("wc: %s: Is a directory", f))
				continue
			}
			parts = append(parts, entry.Content)
		}
		input = strings.Join(parts, "\n")
	} else {
		input = state.StdinPipe
	}

	if input == "" {
		if linesOnly {
			return "0"
		}
		return "      0       0       0"
	}

	lineCount := strings.Count(input, "\n")
	// If the input doesn't end with a newline, there's still one line.
	if len(input) > 0 && !strings.HasSuffix(input, "\n") {
		lineCount++
	}
	wordCount := len(strings.Fields(input))
	byteCount := len(input)

	if linesOnly {
		return fmt.Sprintf("%d", lineCount)
	}
	if wordsOnly {
		return fmt.Sprintf("%d", wordCount)
	}
	if bytesOnly {
		return fmt.Sprintf("%d", byteCount)
	}
	return fmt.Sprintf("%7d %7d %7d", lineCount, wordCount, byteCount)
}

func cmdSort(args []string, state *ShellState) string {
	reverse := false
	unique := false
	var files []string

	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			for _, ch := range a[1:] {
				switch ch {
				case 'r':
					reverse = true
				case 'u':
					unique = true
				}
			}
		} else {
			files = append(files, a)
		}
	}

	var input string
	if len(files) > 0 {
		var parts []string
		for _, f := range files {
			entry := models.Resolve(state.FS, state.CWD, f)
			if entry == nil {
				parts = append(parts, fmt.Sprintf("sort: cannot read: %s: No such file or directory", f))
				continue
			}
			parts = append(parts, entry.Content)
		}
		input = strings.Join(parts, "\n")
	} else {
		input = state.StdinPipe
	}

	if input == "" {
		return ""
	}

	lines := strings.Split(strings.TrimRight(input, "\n"), "\n")
	sort.Strings(lines)
	if reverse {
		for i, j := 0, len(lines)-1; i < j; i, j = i+1, j-1 {
			lines[i], lines[j] = lines[j], lines[i]
		}
	}
	if unique {
		deduped := lines[:0]
		seen := ""
		for _, l := range lines {
			if l != seen || len(deduped) == 0 {
				deduped = append(deduped, l)
				seen = l
			}
		}
		lines = deduped
	}
	return strings.Join(lines, "\n")
}

func cmdUniq(args []string, state *ShellState) string {
	countPrefix := false
	var files []string

	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			for _, ch := range a[1:] {
				if ch == 'c' {
					countPrefix = true
				}
			}
		} else {
			files = append(files, a)
		}
	}

	var input string
	if len(files) > 0 {
		var parts []string
		for _, f := range files {
			entry := models.Resolve(state.FS, state.CWD, f)
			if entry == nil {
				parts = append(parts, fmt.Sprintf("uniq: %s: No such file or directory", f))
				continue
			}
			parts = append(parts, entry.Content)
		}
		input = strings.Join(parts, "\n")
	} else {
		input = state.StdinPipe
	}

	if input == "" {
		return ""
	}

	lines := strings.Split(strings.TrimRight(input, "\n"), "\n")
	var result []string
	var prev string
	count := 0
	for i, l := range lines {
		if i == 0 || l != prev {
			if i > 0 && countPrefix {
				result = append(result, fmt.Sprintf("%7d %s", count, prev))
			} else if i > 0 {
				result = append(result, prev)
			}
			prev = l
			count = 1
		} else {
			count++
		}
	}
	// Flush the last group.
	if countPrefix {
		result = append(result, fmt.Sprintf("%7d %s", count, prev))
	} else {
		result = append(result, prev)
	}
	return strings.Join(result, "\n")
}

// cmdAwk implements a subset of awk that covers common attacker patterns:
//   - Field printing: awk '{print $1}', awk '{print $1, $3}'
//   - Custom separator: awk -F: '{print $1}'
//   - Pattern matching: awk '/pattern/', awk '/pattern/{print $2}'
//   - NR (line number) and NF (number of fields) variables
//   - $0 (entire line), $NF (last field)
//   - BEGIN{…} and END{…} blocks (print only)
//
// All processing is pure string manipulation — no eval, no exec.
func cmdAwk(args []string, state *ShellState) string {
	if len(args) == 0 {
		return "Usage: awk [OPTION] 'program' [FILE]..."
	}

	sep := " "
	splitWhitespace := true
	var program string
	var files []string

	for i := 0; i < len(args); i++ {
		if args[i] == "-F" && i+1 < len(args) {
			sep = args[i+1]
			splitWhitespace = false
			i++
		} else if strings.HasPrefix(args[i], "-F") {
			sep = args[i][2:]
			splitWhitespace = false
		} else if program == "" {
			program = args[i]
		} else {
			files = append(files, args[i])
		}
	}

	if program == "" {
		return "Usage: awk [OPTION] 'program' [FILE]..."
	}

	// Strip surrounding quotes that the fake shell doesn't remove.
	program = strings.Trim(program, "'\"")

	// Determine input.
	var input string
	if len(files) > 0 {
		var parts []string
		for _, f := range files {
			entry := models.Resolve(state.FS, state.CWD, f)
			if entry == nil {
				parts = append(parts, fmt.Sprintf("awk: fatal: can't open file `%s' for reading: No such file or directory", f))
				continue
			}
			if entry.IsDir {
				parts = append(parts, fmt.Sprintf("awk: fatal: can't open file `%s' for reading: Is a directory", f))
				continue
			}
			parts = append(parts, strings.TrimRight(entry.Content, "\n"))
		}
		input = strings.Join(parts, "\n")
	} else {
		input = state.StdinPipe
	}

	// Parse BEGIN / main / END blocks.
	beginBody, mainProg, endBody := awkSplitBlocks(program)

	var output []string

	// BEGIN block.
	if beginBody != "" {
		if out := awkEvalPrint(beginBody, "", nil, 0, 0, sep); out != "" {
			output = append(output, out)
		}
	}

	// Main block.
	if input != "" && mainProg != "" {
		lines := strings.Split(strings.TrimRight(input, "\n"), "\n")
		pattern, action := awkParseRule(mainProg)

		for nr, line := range lines {
			var fields []string
			if splitWhitespace {
				fields = strings.Fields(line)
			} else {
				fields = strings.Split(line, sep)
			}

			if pattern != "" && !strings.Contains(line, pattern) {
				continue
			}

			if action == "" {
				// No action — default is print $0.
				output = append(output, line)
			} else {
				if out := awkEvalPrint(action, line, fields, nr+1, len(fields), sep); out != "" {
					output = append(output, out)
				}
			}
		}
	}

	// END block.
	if endBody != "" {
		lineCount := 0
		if input != "" {
			lineCount = len(strings.Split(strings.TrimRight(input, "\n"), "\n"))
		}
		if out := awkEvalPrint(endBody, "", nil, lineCount, 0, sep); out != "" {
			output = append(output, out)
		}
	}

	return strings.Join(output, "\n")
}

// awkSplitBlocks extracts BEGIN{…}, END{…}, and the main program body.
func awkSplitBlocks(program string) (begin, main, end string) {
	main = program

	if idx := strings.Index(program, "BEGIN{"); idx >= 0 {
		body, closing := awkExtractBraces(program[idx+5:])
		if closing >= 0 {
			begin = body
			main = strings.TrimSpace(program[:idx] + program[idx+5+closing+1:])
		}
	} else if idx := strings.Index(program, "BEGIN {"); idx >= 0 {
		body, closing := awkExtractBraces(program[idx+6:])
		if closing >= 0 {
			begin = body
			main = strings.TrimSpace(program[:idx] + program[idx+6+closing+1:])
		}
	}

	if idx := strings.Index(main, "END{"); idx >= 0 {
		body, closing := awkExtractBraces(main[idx+3:])
		if closing >= 0 {
			end = body
			main = strings.TrimSpace(main[:idx] + main[idx+3+closing+1:])
		}
	} else if idx := strings.Index(main, "END {"); idx >= 0 {
		body, closing := awkExtractBraces(main[idx+4:])
		if closing >= 0 {
			end = body
			main = strings.TrimSpace(main[:idx] + main[idx+4+closing+1:])
		}
	}

	return begin, main, end
}

// awkExtractBraces finds the matching } for a string starting right after {.
// Returns the body inside the braces and the index of the closing brace.
func awkExtractBraces(s string) (string, int) {
	if len(s) == 0 || s[0] != '{' {
		return "", -1
	}
	depth := 1
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return strings.TrimSpace(s[1:i]), i
			}
		}
	}
	return "", -1
}

// awkParseRule splits a rule like /pattern/{action} or {action} or /pattern/.
func awkParseRule(rule string) (pattern, action string) {
	rule = strings.TrimSpace(rule)

	// /pattern/{action} or /pattern/
	if strings.HasPrefix(rule, "/") {
		end := strings.Index(rule[1:], "/")
		if end >= 0 {
			pattern = rule[1 : end+1]
			rest := strings.TrimSpace(rule[end+2:])
			if strings.HasPrefix(rest, "{") && strings.HasSuffix(rest, "}") {
				action = strings.TrimSpace(rest[1 : len(rest)-1])
			} else if rest == "" {
				action = ""
			}
			return pattern, action
		}
	}

	// {action} only
	if strings.HasPrefix(rule, "{") && strings.HasSuffix(rule, "}") {
		action = strings.TrimSpace(rule[1 : len(rule)-1])
		return "", action
	}

	// Bare pattern (no slashes) — treat entire rule as pattern.
	return rule, ""
}

// awkEvalPrint evaluates a simple print statement from an awk action.
// Supports: print, print $N, print $0, print $NF, print NR, print NF,
// print with multiple comma-separated arguments, and literal strings.
func awkEvalPrint(action, line string, fields []string, nr, nf int, sep string) string {
	action = strings.TrimSpace(action)
	if action == "" {
		return line
	}

	// Handle semicolon-separated statements.
	if strings.Contains(action, ";") {
		stmts := strings.Split(action, ";")
		var parts []string
		for _, s := range stmts {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			if out := awkEvalPrint(s, line, fields, nr, nf, sep); out != "" {
				parts = append(parts, out)
			}
		}
		return strings.Join(parts, "\n")
	}

	if !strings.HasPrefix(action, "print") {
		// Unsupported action — silently skip.
		return ""
	}

	printArgs := strings.TrimSpace(action[5:])
	if printArgs == "" {
		return line
	}

	// Parse comma-separated print arguments.
	tokens := awkSplitPrintArgs(printArgs)
	var out []string
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		out = append(out, awkResolveValue(tok, line, fields, nr, nf))
	}
	return strings.Join(out, " ")
}

// awkSplitPrintArgs splits print arguments on commas, respecting quoted strings.
func awkSplitPrintArgs(s string) []string {
	var args []string
	var current strings.Builder
	inQuote := false
	quoteChar := byte(0)

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQuote {
			if ch == quoteChar {
				inQuote = false
			}
			current.WriteByte(ch)
		} else if ch == '"' {
			inQuote = true
			quoteChar = ch
			current.WriteByte(ch)
		} else if ch == ',' {
			args = append(args, current.String())
			current.Reset()
		} else {
			current.WriteByte(ch)
		}
	}
	args = append(args, current.String())
	return args
}

// awkResolveValue resolves a single awk value token.
func awkResolveValue(tok string, line string, fields []string, nr, nf int) string {
	tok = strings.TrimSpace(tok)

	// Quoted string literal.
	if strings.HasPrefix(tok, "\"") && strings.HasSuffix(tok, "\"") && len(tok) >= 2 {
		inner := tok[1 : len(tok)-1]
		// Process basic awk escape sequences.
		inner = strings.ReplaceAll(inner, "\\t", "\t")
		inner = strings.ReplaceAll(inner, "\\n", "\n")
		inner = strings.ReplaceAll(inner, "\\\\", "\\")
		return inner
	}

	switch tok {
	case "$0":
		return line
	case "NR":
		return strconv.Itoa(nr)
	case "NF":
		return strconv.Itoa(nf)
	case "$NF":
		if nf > 0 && len(fields) > 0 {
			return fields[len(fields)-1]
		}
		return ""
	}

	// $N field reference.
	if strings.HasPrefix(tok, "$") {
		n, err := strconv.Atoi(tok[1:])
		if err == nil {
			if n == 0 {
				return line
			}
			if n >= 1 && n <= len(fields) {
				return fields[n-1]
			}
			return ""
		}
	}

	// Bare number — treat as literal.
	if _, err := strconv.Atoi(tok); err == nil {
		return tok
	}

	// Unknown token — return as literal.
	return tok
}
