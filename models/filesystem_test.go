package models

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

// testBaseFS builds a minimal filesystem for testing.
func testBaseFS() *FSEntry {
	embedFS := fstest.MapFS{
		"rootfs/etc/hostname": &fstest.MapFile{Data: []byte("mx1\n")},
		"rootfs/etc/passwd":   &fstest.MapFile{Data: []byte("root:x:0:0:root:/root:/bin/bash\n")},
	}
	return BuildFS(embedFS)
}

// ==========================================================================
// AddChild / RemoveChild
// ==========================================================================

func TestAddChild(t *testing.T) {
	parent := Dir("parent", "drwxr-xr-x", "Jan  1 00:00")
	child := EmptyFile("child.txt", "-rw-r--r--", "Jan  1 00:00")
	parent.AddChild(child)

	if _, ok := parent.Children["child.txt"]; !ok {
		t.Error("child not added")
	}
	// Verify parent is set (by checking Resolve works).
	found := Resolve(parent, "/", "/child.txt")
	if found == nil {
		t.Error("child not resolvable")
	}
}

func TestAddChildNilChildren(t *testing.T) {
	parent := &FSEntry{Name: "dir", IsDir: true}
	child := EmptyFile("file", "-rw-r--r--", "Jan  1 00:00")
	parent.AddChild(child)

	if parent.Children == nil {
		t.Error("Children map should be initialized")
	}
	if _, ok := parent.Children["file"]; !ok {
		t.Error("child not added")
	}
}

func TestRemoveChild(t *testing.T) {
	parent := Dir("parent", "drwxr-xr-x", "Jan  1 00:00",
		EmptyFile("keep.txt", "-rw-r--r--", "Jan  1 00:00"),
		EmptyFile("remove.txt", "-rw-r--r--", "Jan  1 00:00"),
	)

	if !parent.RemoveChild("remove.txt") {
		t.Error("RemoveChild returned false")
	}
	if _, ok := parent.Children["remove.txt"]; ok {
		t.Error("child still exists")
	}
	if _, ok := parent.Children["keep.txt"]; !ok {
		t.Error("other child was removed")
	}
}

func TestRemoveChildNotFound(t *testing.T) {
	parent := Dir("parent", "drwxr-xr-x", "Jan  1 00:00")
	if parent.RemoveChild("nonexistent") {
		t.Error("RemoveChild returned true for nonexistent")
	}
}

// ==========================================================================
// ResolveParent
// ==========================================================================

func TestResolveParent(t *testing.T) {
	root := testBaseFS()

	parent, base := ResolveParent(root, "/", "/etc/newfile")
	if parent == nil {
		t.Fatal("parent is nil")
	}
	if parent.Name != "etc" {
		t.Errorf("parent name = %q, want etc", parent.Name)
	}
	if base != "newfile" {
		t.Errorf("base = %q, want newfile", base)
	}
}

func TestResolveParentNonexistent(t *testing.T) {
	root := testBaseFS()

	parent, _ := ResolveParent(root, "/", "/nonexistent/file")
	if parent != nil {
		t.Error("expected nil parent for nonexistent directory")
	}
}

// ==========================================================================
// DiffFS
// ==========================================================================

func TestDiffFS_NewFile(t *testing.T) {
	base := testBaseFS()
	session := CloneFS(base)

	// Add a new file.
	tmp := Resolve(session, "/", "/tmp")
	tmp.AddChild(&FSEntry{
		Name:    "evil.sh",
		Perm:    "-rw-r--r--",
		Owner:   "root",
		Group:   "root",
		Content: "#!/bin/bash\necho pwned\n",
		Size:    22,
		ModTime: "Jan  1 00:00",
	})

	dir := t.TempDir()
	outputDir := filepath.Join(dir, "session1")
	result, err := DiffFS(base, session, outputDir, MaxFSWriteBytes)
	if err != nil {
		t.Fatal(err)
	}

	if len(result.CreatedFiles) != 1 {
		t.Fatalf("expected 1 created file, got %d: %v", len(result.CreatedFiles), result.CreatedFiles)
	}
	if result.CreatedFiles[0] != "/tmp/evil.sh" {
		t.Errorf("created file = %q", result.CreatedFiles[0])
	}

	// Verify file was written to disk.
	content, err := os.ReadFile(filepath.Join(outputDir, "tmp", "evil.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "#!/bin/bash\necho pwned\n" {
		t.Errorf("file content = %q", string(content))
	}
}

func TestDiffFS_ModifiedFile(t *testing.T) {
	base := testBaseFS()
	session := CloneFS(base)

	// Modify /etc/hostname content.
	entry := Resolve(session, "/", "/etc/hostname")
	entry.Content = "hacked\n"

	dir := t.TempDir()
	outputDir := filepath.Join(dir, "session2")
	result, err := DiffFS(base, session, outputDir, MaxFSWriteBytes)
	if err != nil {
		t.Fatal(err)
	}

	if len(result.ModifiedFiles) != 1 {
		t.Fatalf("expected 1 modified file, got %d: %v", len(result.ModifiedFiles), result.ModifiedFiles)
	}
	if result.ModifiedFiles[0] != "/etc/hostname" {
		t.Errorf("modified file = %q", result.ModifiedFiles[0])
	}

	content, err := os.ReadFile(filepath.Join(outputDir, "etc", "hostname"))
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "hacked\n" {
		t.Errorf("file content = %q", string(content))
	}
}

func TestDiffFS_DeletedFile(t *testing.T) {
	base := testBaseFS()
	session := CloneFS(base)

	// Delete /etc/passwd.
	etc := Resolve(session, "/", "/etc")
	etc.RemoveChild("passwd")

	dir := t.TempDir()
	outputDir := filepath.Join(dir, "session3")
	result, err := DiffFS(base, session, outputDir, MaxFSWriteBytes)
	if err != nil {
		t.Fatal(err)
	}

	if len(result.DeletedFiles) != 1 {
		t.Fatalf("expected 1 deleted file, got %d: %v", len(result.DeletedFiles), result.DeletedFiles)
	}
	if result.DeletedFiles[0] != "/etc/passwd" {
		t.Errorf("deleted file = %q", result.DeletedFiles[0])
	}

	// Verify __deleted__.txt manifest exists.
	manifest, err := os.ReadFile(filepath.Join(outputDir, "__deleted__.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(manifest), "/etc/passwd") {
		t.Errorf("manifest missing /etc/passwd: %q", string(manifest))
	}
}

func TestDiffFS_EmptyDiff(t *testing.T) {
	base := testBaseFS()
	session := CloneFS(base)

	dir := t.TempDir()
	outputDir := filepath.Join(dir, "session4")
	result, err := DiffFS(base, session, outputDir, MaxFSWriteBytes)
	if err != nil {
		t.Fatal(err)
	}

	if len(result.CreatedFiles) != 0 || len(result.ModifiedFiles) != 0 || len(result.DeletedFiles) != 0 {
		t.Error("expected empty diff")
	}

	// Output directory should not be created.
	if _, err := os.Stat(outputDir); !os.IsNotExist(err) {
		t.Error("output directory should not exist for empty diff")
	}
}

func TestDiffFS_MaxBytes(t *testing.T) {
	base := testBaseFS()
	session := CloneFS(base)

	// Add a file that exceeds the limit.
	tmp := Resolve(session, "/", "/tmp")
	largeContent := strings.Repeat("A", 1024)
	tmp.AddChild(&FSEntry{
		Name:    "large.bin",
		Perm:    "-rw-r--r--",
		Owner:   "root",
		Group:   "root",
		Content: largeContent,
		Size:    len(largeContent),
		ModTime: "Jan  1 00:00",
	})

	dir := t.TempDir()
	outputDir := filepath.Join(dir, "session5")
	// Set a very small limit.
	result, err := DiffFS(base, session, outputDir, 100)
	if err != nil {
		t.Fatal(err)
	}

	// File should be truncated.
	content, err := os.ReadFile(filepath.Join(outputDir, "tmp", "large.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if len(content) > 100 {
		t.Errorf("content not truncated: len=%d", len(content))
	}
	if result.BytesWritten > 100 {
		t.Errorf("bytes written exceeds limit: %d", result.BytesWritten)
	}
}

func TestDiffFS_PathTraversal(t *testing.T) {
	base := testBaseFS()
	session := CloneFS(base)

	// Try to create a file with path traversal in the name.
	tmp := Resolve(session, "/", "/tmp")
	tmp.AddChild(&FSEntry{
		Name:    "../../escape.txt",
		Perm:    "-rw-r--r--",
		Owner:   "root",
		Group:   "root",
		Content: "escaped",
		Size:    7,
		ModTime: "Jan  1 00:00",
	})

	dir := t.TempDir()
	outputDir := filepath.Join(dir, "session6")
	_, err := DiffFS(base, session, outputDir, MaxFSWriteBytes)
	if err != nil {
		t.Fatal(err)
	}

	// The file must NOT be written outside outputDir.
	escapedPath := filepath.Join(dir, "escape.txt")
	if _, err := os.Stat(escapedPath); !os.IsNotExist(err) {
		t.Error("path traversal: file escaped the output directory")
	}
}

func TestDiffFS_AggressivePathTraversal(t *testing.T) {
	base := testBaseFS()
	session := CloneFS(base)

	tmp := Resolve(session, "/", "/tmp")
	// Add files with traversal names that could escape the output directory.
	traversalNames := []string{
		"../../escape.txt",
		"../../../etc/passwd",
		"..%2f..%2fescape",
		"....//....//escape",
		"\x00../escape",
		strings.Repeat("../", 100) + "escape.txt",
		"../escape\x00.txt",
		"file/../../../escape",
	}

	for _, name := range traversalNames {
		tmp.AddChild(&FSEntry{
			Name:    name,
			Perm:    "-rw-r--r--",
			Owner:   "root",
			Group:   "root",
			Content: "escaped?",
			Size:    8,
			ModTime: "Jan  1 00:00",
		})
	}

	dir := t.TempDir()
	outputDir := filepath.Join(dir, "contained")
	_, err := DiffFS(base, session, outputDir, MaxFSWriteBytes)
	if err != nil {
		t.Fatal(err)
	}

	// Walk the temp directory and verify no files exist outside outputDir.
	err = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(outputDir, p)
		if strings.HasPrefix(rel, "..") {
			t.Errorf("file escaped output directory: %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDiffFS_MaliciousFileContent(t *testing.T) {
	base := testBaseFS()
	session := CloneFS(base)

	tmp := Resolve(session, "/", "/tmp")
	// File with binary/null content.
	tmp.AddChild(&FSEntry{
		Name:    "binary.bin",
		Perm:    "-rw-r--r--",
		Owner:   "root",
		Group:   "root",
		Content: "\x00\x01\x02\xff\xfe\x7fELF\x00\x00",
		Size:    10,
		ModTime: "Jan  1 00:00",
	})

	dir := t.TempDir()
	outputDir := filepath.Join(dir, "session_bin")
	result, err := DiffFS(base, session, outputDir, MaxFSWriteBytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.CreatedFiles) != 1 {
		t.Fatalf("expected 1 created file, got %d", len(result.CreatedFiles))
	}

	// Content should be preserved exactly.
	content, err := os.ReadFile(filepath.Join(outputDir, "tmp", "binary.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "\x00\x01\x02\xff\xfe\x7fELF\x00\x00" {
		t.Error("binary content not preserved")
	}
}

func TestDiffFS_SymlinkLikeNames(t *testing.T) {
	base := testBaseFS()
	session := CloneFS(base)

	tmp := Resolve(session, "/", "/tmp")
	// Files with names that look like symlink targets.
	names := []string{
		"/etc/passwd",
		"//etc//passwd",
		"./etc/passwd",
	}
	for _, name := range names {
		tmp.AddChild(&FSEntry{
			Name:    name,
			Perm:    "-rw-r--r--",
			Owner:   "root",
			Group:   "root",
			Content: "fake",
			Size:    4,
			ModTime: "Jan  1 00:00",
		})
	}

	dir := t.TempDir()
	outputDir := filepath.Join(dir, "session_symlink")
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("panic during DiffFS with symlink-like names: %v", r)
			}
		}()
		DiffFS(base, session, outputDir, MaxFSWriteBytes)
	}()
}

func TestDiffFS_NewDirectory(t *testing.T) {
	base := testBaseFS()
	session := CloneFS(base)

	// Create nested directories with a file.
	tmp := Resolve(session, "/", "/tmp")
	subDir := Dir("subdir", "drwxr-xr-x", "Jan  1 00:00",
		EmptyFile("nested.txt", "-rw-r--r--", "Jan  1 00:00"),
	)
	subDir.Children["nested.txt"].Content = "nested content"
	subDir.Children["nested.txt"].Size = 14
	tmp.AddChild(subDir)

	dir := t.TempDir()
	outputDir := filepath.Join(dir, "session7")
	result, err := DiffFS(base, session, outputDir, MaxFSWriteBytes)
	if err != nil {
		t.Fatal(err)
	}

	if len(result.CreatedFiles) != 1 {
		t.Fatalf("expected 1 created file, got %d: %v", len(result.CreatedFiles), result.CreatedFiles)
	}

	content, err := os.ReadFile(filepath.Join(outputDir, "tmp", "subdir", "nested.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "nested content" {
		t.Errorf("content = %q", string(content))
	}
}

func TestDiffFS_EmptyDirOnly(t *testing.T) {
	base := testBaseFS()
	session := CloneFS(base)

	// Create an empty directory (mkdir with no files inside).
	tmp := Resolve(session, "/", "/tmp")
	tmp.AddChild(Dir("emptydir", "drwxr-xr-x", "Jan  1 00:00"))

	dir := t.TempDir()
	outputDir := filepath.Join(dir, "session_emptydir")
	result, err := DiffFS(base, session, outputDir, MaxFSWriteBytes)
	if err != nil {
		t.Fatal(err)
	}

	// An empty directory has no file content to diff — should not create output dir.
	if len(result.CreatedFiles) != 0 {
		t.Errorf("expected 0 created files, got %d: %v", len(result.CreatedFiles), result.CreatedFiles)
	}
	if result.BytesWritten != 0 {
		t.Errorf("expected 0 bytes written, got %d", result.BytesWritten)
	}
	if _, err := os.Stat(outputDir); !os.IsNotExist(err) {
		t.Error("output directory should not exist for empty-dir-only diff")
	}
}
