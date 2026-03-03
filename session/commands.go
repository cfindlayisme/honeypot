package session

import (
	"fmt"
	"honeypot/models"
	"honeypot/translations"
	"path"
	"strings"
	"time"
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

// commandRegistry maps command names to their handlers.
var commandRegistry map[string]CommandHandler

func init() {
	commandRegistry = map[string]CommandHandler{
		"ls":       cmdLs,
		"cat":      cmdCat,
		"cd":       cmdCd,
		"pwd":      cmdPwd,
		"whoami":   staticCmd("root"),
		"id":       staticCmd("uid=0(root) gid=0(root) groups=0(root)"),
		"hostname": cmdHostname,
		"arch":     staticCmd("x86_64"),
		"echo":     cmdEcho,
		"uname":    cmdUname,
		"date":     cmdDate,
		"uptime":   staticCmd(" 09:44:12 up 247 days,  6:18,  1 user,  load average: 0.12, 0.08, 0.03"),
		"w":  cmdW,
		"ps": cmdPs,
		"free": staticCmd("               total        used        free      shared  buff/cache   available\n" +
			"Mem:            62Gi       4.2Gi        45Gi       128Mi        12Gi        56Gi\n" +
			"Swap:          2.0Gi         0B       2.0Gi"),
		"df": staticCmd("Filesystem      Size  Used Avail Use% Mounted on\n" +
			"/dev/sda2       931G   48G  836G   6% /\n" +
			"tmpfs            32G     0   32G   0% /dev/shm\n" +
			"tmpfs            13G  1.4M   13G   1% /run\n" +
			"/dev/sda1       512M   78M  435M  16% /boot\n" +
			"tmpfs           6.3G   12K  6.3G   1% /run/user/0"),
		"env":   cmdEnv,
		"lscpu": staticCmd("Architecture:          x86_64\n" +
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
			"  L3:                  20 MiB (1 instance)"),
		"lsblk": staticCmd("NAME   MAJ:MIN RM   SIZE RO TYPE MOUNTPOINTS\n" +
			"sda      8:0    0 931.5G  0 disk\n" +
			"├─sda1   8:1    0   512M  0 part /boot\n" +
			"└─sda2   8:2    0   931G  0 part /"),
		"ifconfig": staticCmd("eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n" +
			"        inet 10.0.1.25  netmask 255.255.255.0  broadcast 10.0.1.255\n" +
			"        inet6 fe80::d6ae:52ff:fe4a:1c38  prefixlen 64  scopeid 0x20<link>\n" +
			"        ether d4:ae:52:4a:1c:38  txqueuelen 1000  (Ethernet)\n" +
			"        RX packets 89421053  bytes 71284631052 (66.3 GiB)\n" +
			"        TX packets 42819410  bytes 38412994128 (35.7 GiB)"),
		"ip":      cmdIp,
		"history": cmdHistory,
		// Read-only filesystem error commands.
		"mkdir": readOnlyCmd,
		"touch": readOnlyCmd,
		"rm":    readOnlyCmd,
		"rmdir": readOnlyCmd,
		"mv":    readOnlyCmd,
		"cp":    readOnlyCmd,
		"wget":    cmdWget,
		"curl":    cmdCurl,
		"whereis": cmdWhereis,
		"which":   cmdWhich,
		"type":    cmdType,
	}
}

// MaxCommandLength is the maximum number of bytes accepted for a single
// command line. Lines longer than this are rejected, matching the behaviour
// of real shells that cap ARG_MAX.
const MaxCommandLength = 64 * 1024

// Execute parses and runs a command line.
func Execute(cmdLine string, state *ShellState) string {
	cmdLine = strings.TrimSpace(cmdLine)
	if cmdLine == "" {
		return ""
	}

	if len(cmdLine) > MaxCommandLength {
		return translations.T("cmd.not_found", cmdLine[:20]+"...")
	}

	parts := strings.Fields(cmdLine)
	name := parts[0]
	args := parts[1:]

	// Path-based invocation (e.g. /usr/bin/ls, ./ls).
	if strings.Contains(name, "/") {
		entry := models.Resolve(state.FS, state.CWD, name)
		if entry == nil {
			return translations.T("cmd.no_such_file", name)
		}
		if entry.IsDir {
			return translations.T("cmd.is_directory", name)
		}
		base := path.Base(name)
		handler, ok := commandRegistry[base]
		if !ok {
			return translations.T("cmd.permission_denied", name)
		}
		return handler(args, state)
	}

	handler, ok := commandRegistry[name]
	if !ok {
		return translations.T("cmd.not_found", name)
	}
	return handler(args, state)
}

// staticCmd returns a handler that always outputs the same string.
func staticCmd(output string) CommandHandler {
	return func(args []string, state *ShellState) string {
		return output
	}
}

func readOnlyCmd(args []string, state *ShellState) string {
	return fmt.Sprintf("-bash: cannot execute: Read-only file system")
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

	return models.FormatLS(entry, showAll, longFmt)
}

func cmdCat(args []string, state *ShellState) string {
	if len(args) == 0 {
		return ""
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

func cmdWget(args []string, state *ShellState) string {
	if len(args) == 0 {
		return "wget: missing URL\nUsage: wget [OPTION]... [URL]..."
	}
	ts := time.Now().UTC().Format("2006-01-02 15:04:05")
	return fmt.Sprintf("--%s--  %s\nResolving failed: Temporary failure in name resolution.\nwget: unable to resolve host address", ts, args[len(args)-1])
}

func cmdCurl(args []string, state *ShellState) string {
	if len(args) == 0 {
		return "curl: try 'curl --help' for more information"
	}
	return fmt.Sprintf("curl: (6) Could not resolve host: %s", args[len(args)-1])
}
