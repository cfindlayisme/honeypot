package session

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"unsafe"
)

// MaxProcessTableBytes is the maximum memory budget for the process table
// per session (128 KiB). When this limit is reached, Add returns an error
// matching what Linux reports when hitting the process limit.
const MaxProcessTableBytes = 128 * 1024

// ErrProcessLimitReached is returned when the process table exceeds its
// memory budget.
var ErrProcessLimitReached = errors.New("fork: retry: Resource temporarily unavailable")

// Process represents a single entry in the fake process table.
type Process struct {
	PID     int
	User    string
	CPU     string
	Mem     string
	VSZ     int
	RSS     int
	TTY     string
	Stat    string
	Start   string
	Time    string
	Command string
}

// estimatedSize returns a rough byte count for this process entry,
// accounting for the struct overhead plus string content.
func (p *Process) estimatedSize() int {
	base := int(unsafe.Sizeof(*p))
	base += len(p.User) + len(p.CPU) + len(p.Mem) + len(p.TTY)
	base += len(p.Stat) + len(p.Start) + len(p.Time) + len(p.Command)
	return base
}

// ProcessTable tracks fake processes for a session. It is safe for
// concurrent use.
type ProcessTable struct {
	mu        sync.Mutex
	processes map[int]*Process
	nextPID   int
	usedBytes int
}

// NewProcessTable creates a process table pre-populated with the system
// daemons a typical Debian mailserver would be running.
func NewProcessTable() *ProcessTable {
	pt := &ProcessTable{
		processes: make(map[int]*Process),
		nextPID:   1300,
	}
	system := []*Process{
		{PID: 1, User: "root", CPU: "0.0", Mem: "0.0", VSZ: 33552, RSS: 8192, TTY: "?", Stat: "Ss", Start: "Jul26", Time: "3:12", Command: "/lib/systemd/systemd --system --deserialize 18"},
		{PID: 218, User: "root", CPU: "0.0", Mem: "0.0", VSZ: 24284, RSS: 5632, TTY: "?", Stat: "Ss", Start: "Jul26", Time: "1:48", Command: "/lib/systemd/systemd-journald"},
		{PID: 312, User: "root", CPU: "0.0", Mem: "0.0", VSZ: 15420, RSS: 4864, TTY: "?", Stat: "Ss", Start: "Jul26", Time: "0:05", Command: "sshd: /usr/sbin/sshd"},
		{PID: 350, User: "root", CPU: "0.0", Mem: "0.0", VSZ: 8536, RSS: 3200, TTY: "?", Stat: "Ss", Start: "Jul26", Time: "0:42", Command: "/usr/sbin/cron -f"},
		{PID: 425, User: "root", CPU: "0.0", Mem: "0.0", VSZ: 52880, RSS: 5248, TTY: "?", Stat: "Ss", Start: "Jul26", Time: "2:31", Command: "/usr/lib/postfix/sbin/master -w"},
		{PID: 428, User: "postfix", CPU: "0.0", Mem: "0.0", VSZ: 53072, RSS: 4736, TTY: "?", Stat: "S", Start: "Jul26", Time: "0:14", Command: "qmgr -l -t unix -u"},
		{PID: 430, User: "postfix", CPU: "0.0", Mem: "0.0", VSZ: 52936, RSS: 4608, TTY: "?", Stat: "S", Start: "09:41", Time: "0:00", Command: "pickup -l -t unix -u -c"},
	}
	for _, p := range system {
		pt.processes[p.PID] = p
		pt.usedBytes += p.estimatedSize()
	}
	return pt
}

// Add inserts a new process and returns its PID. Returns -1 and an error
// if the table's memory budget would be exceeded.
func (pt *ProcessTable) Add(user, tty, stat, start, command string) (int, error) {
	p := &Process{
		PID:     0, // set below
		User:    user,
		CPU:     "0.0",
		Mem:     "0.0",
		VSZ:     7236,
		RSS:     4032,
		TTY:     tty,
		Stat:    stat,
		Start:   start,
		Time:    "0:00",
		Command: command,
	}

	pt.mu.Lock()
	defer pt.mu.Unlock()

	sz := p.estimatedSize()
	if pt.usedBytes+sz > MaxProcessTableBytes {
		return -1, ErrProcessLimitReached
	}

	pid := pt.nextPID
	pt.nextPID++
	p.PID = pid
	pt.processes[pid] = p
	pt.usedBytes += sz
	return pid, nil
}

// Remove deletes a process by PID.
func (pt *ProcessTable) Remove(pid int) {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	if p, ok := pt.processes[pid]; ok {
		pt.usedBytes -= p.estimatedSize()
		delete(pt.processes, pid)
	}
}

// List returns all processes sorted by PID.
func (pt *ProcessTable) List() []*Process {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	procs := make([]*Process, 0, len(pt.processes))
	for _, p := range pt.processes {
		cp := *p
		procs = append(procs, &cp)
	}
	sort.Slice(procs, func(i, j int) bool { return procs[i].PID < procs[j].PID })
	return procs
}

// UsedBytes returns the current estimated memory usage of the table.
func (pt *ProcessTable) UsedBytes() int {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	return pt.usedBytes
}

// FormatPS formats the process list for `ps aux` style output.
func (pt *ProcessTable) FormatPS(full bool) string {
	procs := pt.List()
	if !full {
		var lines []string
		lines = append(lines, "  PID TTY          TIME CMD")
		for _, p := range procs {
			lines = append(lines, fmt.Sprintf("%5d %-8s %8s %s", p.PID, p.TTY, p.Time, p.Command))
		}
		return strings.Join(lines, "\n")
	}

	var lines []string
	lines = append(lines, "USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND")
	for _, p := range procs {
		lines = append(lines, fmt.Sprintf("%-8s %5d  %s  %s %6d %5d %-8s %-4s %-7s %5s %s",
			p.User, p.PID, p.CPU, p.Mem, p.VSZ, p.RSS, p.TTY, p.Stat, p.Start, p.Time, p.Command))
	}
	return strings.Join(lines, "\n")
}

// FormatW formats session info for the `w` command.
func (pt *ProcessTable) FormatW() string {
	procs := pt.List()
	var sessions []string
	for _, p := range procs {
		if p.TTY == "?" || !strings.HasPrefix(p.TTY, "pts/") {
			continue
		}
		if p.Stat != "Ss" {
			continue
		}
		sessions = append(sessions, fmt.Sprintf("%-8s %-8s %-16s %-8s %6s %6s %6s %s",
			p.User, p.TTY, "-", p.Start, "0.00s", "0.01s", "0.00s", p.Command))
	}
	header := " 09:44:12 up 247 days,  6:18,  1 user,  load average: 0.12, 0.08, 0.03\n" +
		"USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT"
	if len(sessions) > 0 {
		return header + "\n" + strings.Join(sessions, "\n")
	}
	return header
}
