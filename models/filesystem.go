package models

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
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

// AddChild adds a child entry to a directory, setting the parent pointer.
// If the directory's Children map is nil, it is initialized.
func (d *FSEntry) AddChild(child *FSEntry) {
	if d.Children == nil {
		d.Children = make(map[string]*FSEntry)
	}
	child.parent = d
	d.Children[child.Name] = child
}

// RemoveChild removes a child by name from a directory.
// Returns true if the child existed and was removed.
func (d *FSEntry) RemoveChild(name string) bool {
	if d.Children == nil {
		return false
	}
	if _, ok := d.Children[name]; !ok {
		return false
	}
	delete(d.Children, name)
	return true
}

// ResolveParent resolves the parent directory for a given path, returning
// the parent entry and the base name of the target. Returns nil if the
// parent directory does not exist.
func ResolveParent(root *FSEntry, cwd, target string) (*FSEntry, string) {
	if !strings.HasPrefix(target, "/") {
		target = path.Join(cwd, target)
	}
	target = path.Clean(target)
	if target == "/" {
		return root, ""
	}
	dir := path.Dir(target)
	base := path.Base(target)
	parent := Resolve(root, "/", dir)
	return parent, base
}

// MaxFSWriteBytes is the maximum total bytes of file content that can be
// written to the virtual filesystem during a single session. This prevents
// memory exhaustion from attackers creating large files.
const MaxFSWriteBytes = 5 * 1024 * 1024

// DiffResult holds the lists of paths that changed between the base and
// session filesystems.
type DiffResult struct {
	CreatedFiles  []string
	ModifiedFiles []string
	DeletedFiles  []string
	BytesWritten  int64
}

// DiffFS compares a session filesystem against the base filesystem and
// writes changed/new files to outputDir. Deleted files are recorded in
// a __deleted__.txt manifest. Writing stops after maxBytes total bytes
// have been written to disk. The outputDir is only created if there are
// actual changes.
func DiffFS(base, session *FSEntry, outputDir string, maxBytes int64) (*DiffResult, error) {
	result := &DiffResult{}

	// Collect changes by walking both trees.
	diffWalk(base, session, "", result)

	// If no changes, return early without creating the output directory.
	if len(result.CreatedFiles) == 0 && len(result.ModifiedFiles) == 0 && len(result.DeletedFiles) == 0 {
		return result, nil
	}

	// Sanitize outputDir to prevent path traversal.
	outputDir = filepath.Clean(outputDir)

	if err := os.MkdirAll(outputDir, 0750); err != nil {
		return result, fmt.Errorf("create session dir: %w", err)
	}

	var bytesWritten int64

	// Write created and modified files.
	for _, p := range append(result.CreatedFiles, result.ModifiedFiles...) {
		if bytesWritten >= maxBytes {
			break
		}
		entry := Resolve(session, "/", p)
		if entry == nil || entry.IsDir {
			continue
		}
		content := entry.Content
		remaining := maxBytes - bytesWritten
		if int64(len(content)) > remaining {
			content = content[:remaining]
		}

		// Sanitize the file path to prevent directory traversal.
		cleanPath := filepath.Join(outputDir, filepath.FromSlash(path.Clean("/"+p)))
		if !strings.HasPrefix(cleanPath, outputDir) {
			continue
		}

		dir := filepath.Dir(cleanPath)
		if err := os.MkdirAll(dir, 0750); err != nil {
			continue
		}
		if err := os.WriteFile(cleanPath, []byte(content), 0640); err != nil {
			continue
		}
		bytesWritten += int64(len(content))
	}

	// Write deleted files manifest.
	if len(result.DeletedFiles) > 0 && bytesWritten < maxBytes {
		manifest := strings.Join(result.DeletedFiles, "\n") + "\n"
		remaining := maxBytes - bytesWritten
		if int64(len(manifest)) > remaining {
			manifest = manifest[:remaining]
		}
		manifestPath := filepath.Join(outputDir, "__deleted__.txt")
		if err := os.WriteFile(manifestPath, []byte(manifest), 0640); err == nil {
			bytesWritten += int64(len(manifest))
		}
	}

	result.BytesWritten = bytesWritten

	// Clean up the output directory if no files were actually created on disk.
	// Check the directory contents rather than bytesWritten, since zero-byte
	// files (e.g., wget/curl placeholders) are legitimate changes.
	entries, _ := os.ReadDir(outputDir)
	if len(entries) == 0 {
		os.RemoveAll(outputDir)
	}

	return result, nil
}

// diffWalk recursively compares base and session trees, collecting paths
// of created, modified, and deleted entries.
func diffWalk(base, session *FSEntry, prefix string, result *DiffResult) {
	if base == nil && session == nil {
		return
	}

	// Check for new entries in session that don't exist in base.
	if session != nil && session.IsDir {
		for name, sessionChild := range session.Children {
			childPath := prefix + "/" + name
			var baseChild *FSEntry
			if base != nil && base.Children != nil {
				baseChild = base.Children[name]
			}
			if baseChild == nil {
				// New entry — collect it and all its descendants.
				collectAll(sessionChild, childPath, result, true)
			} else {
				// Both exist — compare them.
				if !sessionChild.IsDir && !baseChild.IsDir {
					if sessionChild.Content != baseChild.Content {
						result.ModifiedFiles = append(result.ModifiedFiles, childPath)
					}
				} else if sessionChild.IsDir && baseChild.IsDir {
					diffWalk(baseChild, sessionChild, childPath, result)
				} else {
					// Type changed (dir→file or file→dir): treat as delete+create.
					collectAll(baseChild, childPath, result, false)
					collectAll(sessionChild, childPath, result, true)
				}
			}
		}
	}

	// Check for deleted entries that exist in base but not in session.
	if base != nil && base.IsDir {
		for name, baseChild := range base.Children {
			childPath := prefix + "/" + name
			var sessionChild *FSEntry
			if session != nil && session.Children != nil {
				sessionChild = session.Children[name]
			}
			if sessionChild == nil {
				collectAll(baseChild, childPath, result, false)
			}
		}
	}
}

// collectAll adds all files under an entry to either created or deleted lists.
func collectAll(entry *FSEntry, p string, result *DiffResult, created bool) {
	if !entry.IsDir {
		if created {
			result.CreatedFiles = append(result.CreatedFiles, p)
		} else {
			result.DeletedFiles = append(result.DeletedFiles, p)
		}
		return
	}
	for name, child := range entry.Children {
		collectAll(child, p+"/"+name, result, created)
	}
}
