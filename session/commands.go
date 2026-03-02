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
	Processes  *ProcessTable
	LogCh      chan<- models.SessionLog
	SessionID  string
	IP         string
	TTY        string
	ShellPID   int
	SSHSession *models.SSHSession
}

// SendLog sends a log entry through the session's log channel.
// Non-event commands are also recorded in the SSHSession document.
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
	// Record user commands (not lifecycle events) in the session document.
	if s.SSHSession != nil && !strings.HasPrefix(command, "<") {
		s.SSHSession.AddCommand(command)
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
	return fmt.Sprintf("root@raspberrypi:%s# ", dir)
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
		"hostname": staticCmd("raspberrypi"),
		"arch":     staticCmd("aarch64"),
		"echo":     cmdEcho,
		"uname":    cmdUname,
		"date":     staticCmd("Sat 14 Feb 2026 09:44:12 AM GMT"),
		"uptime":   staticCmd(" 09:44:12 up 71 days, 22:31,  1 user,  load average: 0.08, 0.03, 0.01"),
		"w":  cmdW,
		"ps": cmdPs,
		"free":  cmdFree,
		"df":    cmdDf,
		"env":   cmdEnv,
		"lscpu": staticCmd("Architecture:             aarch64\n" +
			"  CPU op-mode(s):          32-bit, 64-bit\n" +
			"  Byte Order:              Little Endian\n" +
			"CPU(s):                    4\n" +
			"  On-line CPU(s) list:     0-3\n" +
			"Vendor ID:                 ARM\n" +
			"  Model name:              Cortex-A72\n" +
			"  Model:                   3\n" +
			"  Thread(s) per core:      1\n" +
			"  Core(s) per socket:      4\n" +
			"  Socket(s):               1\n" +
			"  Stepping:                r0p3\n" +
			"  CPU(s) scaling MHz:      100%\n" +
			"  CPU max MHz:             1800.0000\n" +
			"  CPU min MHz:             600.0000"),
		"lsblk": staticCmd("NAME        MAJ:MIN RM  SIZE RO TYPE MOUNTPOINTS\n" +
			"mmcblk0     179:0    0 29.7G  0 disk \n" +
			"├─mmcblk0p1 179:1    0  255M  0 part /boot/firmware\n" +
			"└─mmcblk0p2 179:2    0 29.5G  0 part /"),
		"ifconfig": staticCmd("eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n" +
			"        inet 192.168.1.42  netmask 255.255.255.0  broadcast 192.168.1.255\n" +
			"        inet6 fe80::dea6:32ff:fe15:3c9a  prefixlen 64  scopeid 0x20<link>\n" +
			"        ether dc:a6:32:15:3c:9a  txqueuelen 1000  (Ethernet)\n" +
			"        RX packets 1842301  bytes 1284719052 (1.1 GiB)\n" +
			"        TX packets 482910  bytes 68419284 (65.2 MiB)\n" +
			"\n" +
			"wlan0: flags=4099<UP,BROADCAST,MULTICAST>  mtu 1500\n" +
			"        ether dc:a6:32:15:3c:9b  txqueuelen 1000  (Ethernet)"),
		"ip":      cmdIp,
		"history": staticCmd("    1  apt update\n    2  apt upgrade -y\n    3  raspi-config\n    4  vcgencmd measure_temp\n    5  df -h\n    6  history"),
		"vcgencmd": cmdVcgencmd,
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
	if len(args) == 0 {
		return "Linux"
	}
	flag := args[0]
	switch flag {
	case "-a":
		return "Linux raspberrypi 6.1.0-rpi7-rpi-v8 #1 SMP PREEMPT Debian 1:6.1.63-1+rpt1 (2023-11-24) aarch64 GNU/Linux"
	case "-r":
		return "6.1.0-rpi7-rpi-v8"
	case "-m":
		return "aarch64"
	case "-n":
		return "raspberrypi"
	case "-s":
		return "Linux"
	case "-v":
		return "#1 SMP PREEMPT Debian 1:6.1.63-1+rpt1 (2023-11-24)"
	case "-o":
		return "GNU/Linux"
	default:
		return "Linux"
	}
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

func cmdFree(args []string, state *ShellState) string {
	return "               total        used        free      shared  buff/cache   available\n" +
		"Mem:           3.7Gi       312Mi       2.8Gi       9.0Mi       628Mi       3.3Gi\n" +
		"Swap:           99Mi         0B        99Mi"
}

func cmdDf(args []string, state *ShellState) string {
	return "Filesystem      Size  Used Avail Use% Mounted on\n" +
		"/dev/mmcblk0p2   29G  4.8G   23G  18% /\n" +
		"tmpfs           1.8G     0  1.8G   0% /dev/shm\n" +
		"tmpfs           732M  1.1M  731M   1% /run\n" +
		"/dev/mmcblk0p1  255M   52M  204M  21% /boot/firmware\n" +
		"tmpfs           366M   16K  366M   1% /run/user/0"
}

func cmdEnv(args []string, state *ShellState) string {
	return fmt.Sprintf("SHELL=/bin/bash\n"+
		"PWD=%s\n"+
		"LOGNAME=root\n"+
		"HOME=/root\n"+
		"LANG=en_GB.UTF-8\n"+
		"TERM=xterm-256color\n"+
		"USER=root\n"+
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", state.CWD)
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
			"    inet 192.168.1.42/24 brd 192.168.1.255 scope global dynamic noprefixroute eth0\n" +
			"3: wlan0: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500"
	case "r", "route":
		return "default via 192.168.1.1 dev eth0 proto dhcp src 192.168.1.42 metric 100\n" +
			"192.168.1.0/24 dev eth0 proto kernel scope link src 192.168.1.42 metric 100"
	case "link":
		return "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\n" +
			"    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n" +
			"2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP mode DEFAULT group default qlen 1000\n" +
			"    link/ether dc:a6:32:15:3c:9a brd ff:ff:ff:ff:ff:ff\n" +
			"3: wlan0: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 qdisc pfifo_fast state DOWN mode DORMANT group default qlen 1000\n" +
			"    link/ether dc:a6:32:15:3c:9b brd ff:ff:ff:ff:ff:ff"
	default:
		return fmt.Sprintf("Object \"%s\" is unknown, try \"ip help\".", args[0])
	}
}

func cmdVcgencmd(args []string, state *ShellState) string {
	if len(args) == 0 {
		return "usage: vcgencmd command [parameters]"
	}
	switch args[0] {
	case "measure_temp":
		return "temp=48.3'C"
	case "get_throttled":
		return "throttled=0x0"
	case "measure_volts":
		return "volt=1.3500V"
	case "get_mem":
		if len(args) > 1 && args[1] == "gpu" {
			return "gpu=128M"
		}
		return "arm=3840M"
	case "version":
		return "Dec 11 2023 12:07:04\nCopyright (c) 2012 Broadcom\nversion 6557e5c5 (release) (embedded)"
	default:
		return fmt.Sprintf("error=1 error_msg=\"Unknown command\"")
	}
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
	return fmt.Sprintf("--2026-02-14 09:44:12--  %s\nResolving failed: Temporary failure in name resolution.\nwget: unable to resolve host address", args[len(args)-1])
}

func cmdCurl(args []string, state *ShellState) string {
	if len(args) == 0 {
		return "curl: try 'curl --help' for more information"
	}
	return fmt.Sprintf("curl: (6) Could not resolve host: %s", args[len(args)-1])
}
