package models

import (
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
)

// FSEntry represents a single file or directory in the virtual filesystem.
type FSEntry struct {
	Name     string
	IsDir    bool
	Perm     string // e.g. "drwxr-xr-x" or "-rw-r--r--"
	Owner    string
	Group    string
	Size     int
	ModTime  string // e.g. "Dec  5 11:32"
	Content  string // file body (empty for dirs)
	Children map[string]*FSEntry
	parent   *FSEntry
}

// Dir creates a directory entry.
func Dir(name, perm, modTime string, children ...*FSEntry) *FSEntry {
	d := &FSEntry{
		Name:     name,
		IsDir:    true,
		Perm:     perm,
		Owner:    "root",
		Group:    "root",
		Size:     4096,
		ModTime:  modTime,
		Children: make(map[string]*FSEntry),
	}
	for _, c := range children {
		c.parent = d
		d.Children[c.Name] = c
	}
	return d
}

// EmptyFile creates a file entry with no content (content loaded later from embed).
func EmptyFile(name, perm, modTime string) *FSEntry {
	return &FSEntry{
		Name:    name,
		Perm:    perm,
		Owner:   "root",
		Group:   "root",
		ModTime: modTime,
	}
}

// DirOwned creates a directory with a custom owner/group.
func DirOwned(name, perm, owner, group, modTime string, children ...*FSEntry) *FSEntry {
	d := Dir(name, perm, modTime, children...)
	d.Owner = owner
	d.Group = group
	return d
}

// FileOwned creates a file with a custom owner/group (content loaded later from embed).
func FileOwned(name, perm, owner, group, modTime string) *FSEntry {
	f := EmptyFile(name, perm, modTime)
	f.Owner = owner
	f.Group = group
	return f
}

// BinFile creates an executable binary file entry with a fake ELF header content.
// The size parameter sets a realistic file size for ls -l output.
func BinFile(name string, size int) *FSEntry {
	return &FSEntry{
		Name:    name,
		Perm:    "-rwxr-xr-x",
		Owner:   "root",
		Group:   "root",
		Size:    size,
		ModTime: "Nov 28  2023",
		Content: "\x7fELF\x02\x01\x01\x00",
	}
}

// Resolve resolves an absolute or relative path from cwd against the filesystem root.
// Returns nil if not found.
func Resolve(root *FSEntry, cwd, target string) *FSEntry {
	if target == "" {
		target = cwd
	}
	if !strings.HasPrefix(target, "/") {
		target = path.Join(cwd, target)
	}
	target = path.Clean(target)

	if target == "/" {
		return root
	}

	parts := strings.Split(strings.TrimPrefix(target, "/"), "/")
	cur := root
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if p == ".." {
			if cur.parent != nil {
				cur = cur.parent
			}
			continue
		}
		if !cur.IsDir {
			return nil
		}
		child, ok := cur.Children[p]
		if !ok {
			return nil
		}
		cur = child
	}
	return cur
}

// FormatLS formats a directory listing. If entry is a file, shows just that file.
func FormatLS(entry *FSEntry, showAll, longFmt bool) string {
	if !entry.IsDir {
		if longFmt {
			return formatLong(entry)
		}
		return entry.Name
	}

	names := sortedChildren(entry, showAll)
	if !longFmt {
		return strings.Join(names, "  ")
	}

	var lines []string
	total := 0
	if showAll {
		total += 4 + 4
	}
	for _, n := range names {
		if n == "." || n == ".." {
			continue
		}
		c := entry.Children[n]
		total += (c.Size + 4095) / 4096 * 4
	}
	lines = append(lines, fmt.Sprintf("total %d", total))

	if showAll {
		lines = append(lines, formatLongEntry(".", entry))
		parentPerm := "drwxr-xr-x"
		if entry.parent != nil {
			parentPerm = entry.parent.Perm
		}
		lines = append(lines, formatLongAs("..", parentPerm, entry.Owner, entry.Group, entry.Size, entry.ModTime))
	}

	for _, n := range names {
		if n == "." || n == ".." {
			continue
		}
		c := entry.Children[n]
		lines = append(lines, formatLong(c))
	}
	return strings.Join(lines, "\n")
}

// FormatLSOneLine formats a directory listing with one entry per line,
// matching the behaviour of ls when stdout is not a terminal (e.g. piped).
func FormatLSOneLine(entry *FSEntry, showAll bool) string {
	names := sortedChildren(entry, showAll)
	return strings.Join(names, "\n")
}

func sortedChildren(entry *FSEntry, showAll bool) []string {
	var names []string
	for n := range entry.Children {
		if !showAll && strings.HasPrefix(n, ".") {
			continue
		}
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func formatLong(e *FSEntry) string {
	linkCount := 1
	if e.IsDir {
		linkCount = 2 + len(e.Children)
	}
	return fmt.Sprintf("%s %2d %-5s %-5s %5d %s %s",
		e.Perm, linkCount, e.Owner, e.Group, e.Size, e.ModTime, e.Name)
}

func formatLongEntry(displayName string, e *FSEntry) string {
	linkCount := 2 + len(e.Children)
	return fmt.Sprintf("%s %2d %-5s %-5s %5d %s %s",
		e.Perm, linkCount, e.Owner, e.Group, e.Size, e.ModTime, displayName)
}

func formatLongAs(displayName, perm, owner, group string, size int, modTime string) string {
	return fmt.Sprintf("%s %2d %-5s %-5s %5d %s %s",
		perm, 18, owner, group, size, modTime, displayName)
}

// BuildFS constructs the virtual filesystem tree and loads file contents from the
// embedded rootfs. The embedFS should contain files under "rootfs/..." matching
// the tree paths (e.g. "rootfs/etc/passwd").
func BuildFS(embedFS fs.FS) *FSEntry {
	// Binary entries shared between /usr/bin and /bin (Debian 12 merges these).
	usrBinEntries := []*FSEntry{
		BinFile("arch", 35088),
		BinFile("bash", 1396520),
		BinFile("cat", 43416),
		BinFile("cp", 153432),
		BinFile("curl", 257336),
		BinFile("date", 100168),
		BinFile("df", 93576),
		BinFile("echo", 35000),
		BinFile("env", 43288),
		BinFile("free", 27056),
		BinFile("hostname", 22736),
		BinFile("id", 51432),
		BinFile("ip", 680824),
		BinFile("ls", 142144),
		BinFile("lsblk", 97136),
		BinFile("lscpu", 105648),
		BinFile("mkdir", 80488),
		BinFile("mv", 145408),
		BinFile("ps", 137000),
		BinFile("pwd", 39264),
		BinFile("rm", 72408),
		BinFile("rmdir", 39264),
		BinFile("touch", 100168),
		BinFile("uname", 39264),
		BinFile("uptime", 22768),
		BinFile("w", 27168),
		BinFile("wget", 495000),
		BinFile("whereis", 27312),
		BinFile("which", 14768),
		BinFile("whoami", 35000),
	}

	usrSbinEntries := []*FSEntry{
		BinFile("ifconfig", 76800),
		BinFile("postconf", 366856),
		BinFile("postfix", 171648),
		BinFile("postqueue", 186328),
		BinFile("postcat", 157384),
	}

	// Build /usr/bin and /usr/sbin directories.
	usrBinDir := Dir("bin", "drwxr-xr-x", "Sep 30  2024", usrBinEntries...)
	usrSbinDir := Dir("sbin", "drwxr-xr-x", "Sep 30  2024", usrSbinEntries...)

	// /bin and /sbin mirror /usr/bin and /usr/sbin on Debian 12.
	binMirror := make([]*FSEntry, len(usrBinEntries))
	for i, e := range usrBinEntries {
		binMirror[i] = BinFile(e.Name, e.Size)
	}
	sbinMirror := make([]*FSEntry, len(usrSbinEntries))
	for i, e := range usrSbinEntries {
		sbinMirror[i] = BinFile(e.Name, e.Size)
	}

	root := Dir("/", "drwxr-xr-x", "Sep 30  2024",
		Dir("bin", "drwxr-xr-x", "Sep 30  2024", binMirror...),
		Dir("boot", "drwxr-xr-x", "Sep 30  2024",
			Dir("grub", "drwxr-xr-x", "Sep 30  2024",
				EmptyFile("grub.cfg", "-rw-r--r--", "Sep 30  2024"),
			),
		),
		Dir("dev", "drwxr-xr-x", "Sep 30  2024"),
		Dir("etc", "drwxr-xr-x", "Sep 30  2024",
			EmptyFile("hostname", "-rw-r--r--", "Sep 30  2024"),
			EmptyFile("hosts", "-rw-r--r--", "Sep 30  2024"),
			EmptyFile("passwd", "-rw-r--r--", "Sep 30  2024"),
			EmptyFile("shadow", "-rw-r-----", "Sep 30  2024"),
			EmptyFile("os-release", "-rw-r--r--", "Sep 30  2024"),
			EmptyFile("issue", "-rw-r--r--", "Sep 30  2024"),
			EmptyFile("resolv.conf", "-rw-r--r--", "Sep 30  2024"),
			EmptyFile("fstab", "-rw-r--r--", "Sep 30  2024"),
			EmptyFile("crontab", "-rw-r--r--", "Sep 30  2024"),
			EmptyFile("motd", "-rw-r--r--", "Sep 30  2024"),
			Dir("ssh", "drwxr-xr-x", "Sep 30  2024",
				EmptyFile("sshd_config", "-rw-r--r--", "Sep 30  2024"),
			),
			Dir("network", "drwxr-xr-x", "Sep 30  2024",
				EmptyFile("interfaces", "-rw-r--r--", "Sep 30  2024"),
			),
			Dir("postfix", "drwxr-xr-x", "Sep 30  2024",
				EmptyFile("main.cf", "-rw-r--r--", "Sep 30  2024"),
			),
		),
		Dir("home", "drwxr-xr-x", "Sep 30  2024"),
		Dir("lib", "drwxr-xr-x", "Sep 30  2024"),
		Dir("media", "drwxr-xr-x", "Sep 30  2024"),
		Dir("mnt", "drwxr-xr-x", "Sep 30  2024"),
		Dir("opt", "drwxr-xr-x", "Sep 30  2024"),
		Dir("proc", "dr-xr-xr-x", "Jun 12 14:22",
			EmptyFile("cpuinfo", "-r--r--r--", "Jun 12 14:22"),
			EmptyFile("version", "-r--r--r--", "Jun 12 14:22"),
			EmptyFile("meminfo", "-r--r--r--", "Jun 12 14:22"),
			EmptyFile("uptime", "-r--r--r--", "Jun 12 14:22"),
			Dir("sys", "dr-xr-xr-x", "Jun 12 14:22",
				Dir("kernel", "dr-xr-xr-x", "Jun 12 14:22",
					EmptyFile("pid_max", "-r--r--r--", "Jun 12 14:22"),
				),
			),
		),
		Dir("root", "drwx------", "Jun 12 14:22",
			EmptyFile(".bashrc", "-rw-r--r--", "Apr 10  2021"),
			EmptyFile(".profile", "-rw-r--r--", "Jul  9  2019"),
			EmptyFile(".bash_history", "-rw-------", "Jun 12 14:22"),
		),
		Dir("run", "drwxr-xr-x", "Jun 12 14:22",
			Dir("sshd", "drwx------", "Jun 12 14:22"),
		),
		Dir("sbin", "drwxr-xr-x", "Sep 30  2024", sbinMirror...),
		Dir("srv", "drwxr-xr-x", "Sep 30  2024"),
		Dir("sys", "dr-xr-xr-x", "Jun 12 14:22",
			Dir("class", "drwxr-xr-x", "Jun 12 14:22",
				Dir("thermal", "drwxr-xr-x", "Jun 12 14:22",
					Dir("thermal_zone0", "drwxr-xr-x", "Jun 12 14:22",
						EmptyFile("temp", "-r--r--r--", "Jun 12 14:22"),
						EmptyFile("type", "-r--r--r--", "Jun 12 14:22"),
					),
				),
			),
		),
		Dir("tmp", "drwxrwxrwt", "Jun 12 14:22"),
		Dir("usr", "drwxr-xr-x", "Sep 30  2024",
			usrBinDir,
			usrSbinDir,
			Dir("lib", "drwxr-xr-x", "Sep 30  2024",
				Dir("postfix", "drwxr-xr-x", "Sep 30  2024",
					Dir("sbin", "drwxr-xr-x", "Sep 30  2024",
						BinFile("master", 268432),
					),
				),
			),
			Dir("share", "drwxr-xr-x", "Sep 30  2024"),
			Dir("local", "drwxr-xr-x", "Sep 30  2024",
				Dir("bin", "drwxr-xr-x", "Sep 30  2024"),
				Dir("lib", "drwxr-xr-x", "Sep 30  2024"),
			),
		),
		Dir("var", "drwxr-xr-x", "Sep 30  2024",
			Dir("log", "drwxr-xr-x", "Jun 12 14:22",
				EmptyFile("syslog", "-rw-r-----", "Jun 12 14:22"),
				EmptyFile("auth.log", "-rw-r-----", "Jun 12 14:22"),
				EmptyFile("daemon.log", "-rw-r-----", "Jun 12 14:22"),
				EmptyFile("mail.log", "-rw-r-----", "Jun 12 14:22"),
			),
			Dir("tmp", "drwxrwxrwt", "Jun 12 14:22"),
			Dir("cache", "drwxr-xr-x", "Sep 30  2024"),
			Dir("spool", "drwxr-xr-x", "Sep 30  2024",
				DirOwned("postfix", "drwxr-xr-x", "postfix", "root", "Sep 30  2024"),
			),
		),
	)

	root.parent = root
	wireParents(root)
	loadContent(root, embedFS, "rootfs")
	return root
}

func wireParents(entry *FSEntry) {
	for _, c := range entry.Children {
		c.parent = entry
		if c.IsDir {
			wireParents(c)
		}
	}
}

// CloneFS performs a deep copy of the filesystem tree so each session gets
// an independent copy that can be mutated without affecting others.
func CloneFS(root *FSEntry) *FSEntry {
	clone := cloneEntry(root)
	clone.parent = clone
	wireParents(clone)
	return clone
}

func cloneEntry(e *FSEntry) *FSEntry {
	cp := &FSEntry{
		Name:    e.Name,
		IsDir:   e.IsDir,
		Perm:    e.Perm,
		Owner:   e.Owner,
		Group:   e.Group,
		Size:    e.Size,
		ModTime: e.ModTime,
		Content: e.Content,
	}
	if e.IsDir && e.Children != nil {
		cp.Children = make(map[string]*FSEntry, len(e.Children))
		for name, child := range e.Children {
			cp.Children[name] = cloneEntry(child)
		}
	}
	return cp
}

// loadContent walks the tree and reads matching files from the embedded FS.
func loadContent(entry *FSEntry, embedFS fs.FS, prefix string) {
	if entry.IsDir {
		for _, c := range entry.Children {
			childPath := prefix + "/" + c.Name
			loadContent(c, embedFS, childPath)
		}
		return
	}

	data, err := fs.ReadFile(embedFS, prefix)
	if err != nil {
		return
	}
	entry.Content = string(data)
	entry.Size = len(entry.Content)
}
