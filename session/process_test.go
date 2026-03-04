package session

import (
	"honeypot/models"
	"sync"
	"testing"
	"testing/fstest"
)

// --- ProcessTable unit tests ---

func TestProcessTableNewHasSystemProcesses(t *testing.T) {
	pt := NewProcessTable()
	procs := pt.List()
	if len(procs) < 7 {
		t.Fatalf("expected at least 7 system processes, got %d", len(procs))
	}
	// PID 1 should always be init.
	if procs[0].PID != 1 || procs[0].Command != "/lib/systemd/systemd --system --deserialize 18" {
		t.Errorf("first process: PID=%d Command=%q", procs[0].PID, procs[0].Command)
	}
}

func TestProcessTableAddAndRemove(t *testing.T) {
	pt := NewProcessTable()
	initial := len(pt.List())

	pid1, err := pt.Add("root", "pts/0", "Ss", "09:22", "-bash")
	if err != nil {
		t.Fatalf("Add failed: %v", err)
	}
	pid2, err := pt.Add("root", "pts/0", "R+", "09:44", "ps aux")
	if err != nil {
		t.Fatalf("Add failed: %v", err)
	}

	if pid2 <= pid1 {
		t.Errorf("PIDs should increment: pid1=%d pid2=%d", pid1, pid2)
	}

	procs := pt.List()
	if len(procs) != initial+2 {
		t.Errorf("expected %d processes, got %d", initial+2, len(procs))
	}

	pt.Remove(pid1)
	procs = pt.List()
	if len(procs) != initial+1 {
		t.Errorf("after remove: expected %d processes, got %d", initial+1, len(procs))
	}

	// Removing non-existent PID should not panic.
	pt.Remove(99999)
}

func TestProcessTableListSorted(t *testing.T) {
	pt := NewProcessTable()
	pt.Add("root", "pts/0", "Ss", "09:22", "-bash")
	pt.Add("root", "pts/1", "Ss", "09:23", "-bash")

	procs := pt.List()
	for i := 1; i < len(procs); i++ {
		if procs[i].PID <= procs[i-1].PID {
			t.Errorf("not sorted at index %d: PID %d <= %d", i, procs[i].PID, procs[i-1].PID)
		}
	}
}

func TestProcessTableListReturnsCopies(t *testing.T) {
	pt := NewProcessTable()
	pid, _ := pt.Add("root", "pts/0", "Ss", "09:22", "-bash")

	procs := pt.List()
	// Mutate the returned copy.
	for _, p := range procs {
		if p.PID == pid {
			p.Command = "MUTATED"
		}
	}

	// Original should be unchanged.
	procs2 := pt.List()
	for _, p := range procs2 {
		if p.PID == pid && p.Command == "MUTATED" {
			t.Error("List() returned a reference, not a copy")
		}
	}
}

func TestProcessTableMemoryLimit(t *testing.T) {
	pt := NewProcessTable()
	var count int
	for {
		_, err := pt.Add("root", "pts/0", "R+", "09:44", "stress")
		if err != nil {
			if err != ErrProcessLimitReached {
				t.Fatalf("unexpected error: %v", err)
			}
			break
		}
		count++
		if count > 10000 {
			t.Fatal("memory limit never triggered")
		}
	}
	if count == 0 {
		t.Error("should have added at least one process before hitting limit")
	}
	if pt.UsedBytes() > MaxProcessTableBytes {
		t.Errorf("usedBytes %d exceeds max %d", pt.UsedBytes(), MaxProcessTableBytes)
	}
}

func TestProcessTableMemoryLimitLargeCommand(t *testing.T) {
	pt := NewProcessTable()
	// Try to add a process with a huge command string.
	bigCmd := make([]byte, MaxProcessTableBytes+1)
	for i := range bigCmd {
		bigCmd[i] = 'A'
	}
	_, err := pt.Add("root", "pts/0", "R+", "09:44", string(bigCmd))
	if err != ErrProcessLimitReached {
		t.Errorf("expected ErrProcessLimitReached, got %v", err)
	}
}

func TestProcessTableRemoveFreesBytes(t *testing.T) {
	pt := NewProcessTable()
	before := pt.UsedBytes()

	pid, _ := pt.Add("root", "pts/0", "Ss", "09:22", "-bash")
	after := pt.UsedBytes()
	if after <= before {
		t.Error("usedBytes should increase after Add")
	}

	pt.Remove(pid)
	final := pt.UsedBytes()
	if final != before {
		t.Errorf("usedBytes after Remove: got %d, want %d", final, before)
	}
}

// --- Concurrency tests (run with -race) ---

func TestProcessTableConcurrentAddRemove(t *testing.T) {
	pt := NewProcessTable()
	var wg sync.WaitGroup

	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pid, err := pt.Add("root", "pts/0", "R+", "09:44", "test")
			if err == nil {
				// Read in between to exercise concurrent List + Remove.
				_ = pt.List()
				pt.Remove(pid)
			}
		}()
	}
	wg.Wait()

	// Only system processes should remain.
	procs := pt.List()
	for _, p := range procs {
		if p.Start != "Jul26" && p.Start != "09:41" {
			t.Errorf("non-system process remaining: PID=%d Command=%q Start=%q", p.PID, p.Command, p.Start)
		}
	}
}

func TestProcessTableConcurrentList(t *testing.T) {
	pt := NewProcessTable()
	pt.Add("root", "pts/0", "Ss", "09:22", "-bash")

	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			procs := pt.List()
			if len(procs) == 0 {
				t.Error("List returned empty")
			}
		}()
	}
	wg.Wait()
}

func TestProcessTableConcurrentAddUntilLimit(t *testing.T) {
	pt := NewProcessTable()
	var wg sync.WaitGroup
	var mu sync.Mutex
	var pids []int
	var limitHit int

	// Use a 512-byte command so we hit the 128KB limit with fewer goroutines.
	bigCmd := string(make([]byte, 512))
	for i := 0; i < 500; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pid, err := pt.Add("root", "pts/0", "R+", "09:44", bigCmd)
			if err == ErrProcessLimitReached {
				mu.Lock()
				limitHit++
				mu.Unlock()
				return
			}
			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}
			mu.Lock()
			pids = append(pids, pid)
			mu.Unlock()
		}()
	}
	wg.Wait()

	if limitHit == 0 {
		t.Error("expected at least one goroutine to hit the limit")
	}
}

// --- FormatPS / FormatW tests ---

func TestFormatPSFull(t *testing.T) {
	pt := NewProcessTable()
	pt.Add("root", "pts/0", "Ss", "09:22", "-bash")

	out := pt.FormatPS(true)
	if len(out) == 0 {
		t.Fatal("FormatPS(true) returned empty")
	}
	// Header should be present.
	if !contains(out, "USER") || !contains(out, "PID") {
		t.Error("missing header in full ps output")
	}
	if !contains(out, "/lib/systemd/systemd --system --deserialize 18") {
		t.Error("missing init process")
	}
	if !contains(out, "-bash") {
		t.Error("missing bash process")
	}
}

func TestFormatPSShort(t *testing.T) {
	pt := NewProcessTable()
	pt.Add("root", "pts/0", "Ss", "09:22", "-bash")

	out := pt.FormatPS(false)
	if !contains(out, "PID") || !contains(out, "TTY") {
		t.Error("missing header in short ps output")
	}
}

func TestFormatW(t *testing.T) {
	pt := NewProcessTable()
	pt.Add("root", "pts/0", "Ss", "09:22", "-bash")

	out := pt.FormatW()
	if !contains(out, "USER") || !contains(out, "TTY") {
		t.Error("missing header in w output")
	}
	if !contains(out, "pts/0") {
		t.Error("missing session in w output")
	}
}

func TestFormatWNoSessions(t *testing.T) {
	pt := NewProcessTable()
	// No pts sessions added.
	out := pt.FormatW()
	if !contains(out, "USER") {
		t.Error("missing header in w output")
	}
	// Should not have pts entries.
	if contains(out, "pts/") {
		t.Error("unexpected pts entry in w output with no sessions")
	}
}

// --- CloneFS independence test ---

func TestCloneFSIndependence(t *testing.T) {
	embedFS := fstest.MapFS{
		"rootfs/etc/hostname": &fstest.MapFile{Data: []byte("mx1\n")},
		"rootfs/etc/passwd":   &fstest.MapFile{Data: []byte("root:x:0:0:root:/root:/bin/bash\n")},
	}
	original := models.BuildFS(embedFS)
	clone := models.CloneFS(original)

	// Modify the clone's hostname content.
	hostnameClone := models.Resolve(clone, "/", "/etc/hostname")
	if hostnameClone == nil {
		t.Fatal("could not resolve /etc/hostname in clone")
	}
	hostnameClone.Content = "hacked\n"
	hostnameClone.Size = len(hostnameClone.Content)

	// Original should be unchanged.
	hostnameOrig := models.Resolve(original, "/", "/etc/hostname")
	if hostnameOrig == nil {
		t.Fatal("could not resolve /etc/hostname in original")
	}
	if hostnameOrig.Content != "mx1\n" {
		t.Errorf("original was mutated: got %q", hostnameOrig.Content)
	}
}

func TestCloneFSDeepStructure(t *testing.T) {
	embedFS := fstest.MapFS{
		"rootfs/etc/hostname":  &fstest.MapFile{Data: []byte("mx1\n")},
		"rootfs/etc/passwd":    &fstest.MapFile{Data: []byte("root:x:0:0:root:/root:/bin/bash\n")},
		"rootfs/root/.bashrc":  &fstest.MapFile{Data: []byte("# ~/.bashrc\n")},
		"rootfs/root/.profile": &fstest.MapFile{Data: []byte("# ~/.profile\n")},
	}
	original := models.BuildFS(embedFS)
	clone := models.CloneFS(original)

	// Verify traversal works on the clone.
	entry := models.Resolve(clone, "/root", ".bashrc")
	if entry == nil {
		t.Fatal("could not resolve relative path in clone")
	}
	if entry.Content != "# ~/.bashrc\n" {
		t.Errorf("clone .bashrc content: %q", entry.Content)
	}

	// Verify parent pointers work (cd ..).
	etc := models.Resolve(clone, "/etc", "..")
	if etc == nil {
		t.Fatal("could not resolve /etc/.. in clone")
	}
}

func TestCloneFSConcurrent(t *testing.T) {
	embedFS := fstest.MapFS{
		"rootfs/etc/hostname": &fstest.MapFile{Data: []byte("mx1\n")},
		"rootfs/etc/passwd":   &fstest.MapFile{Data: []byte("root:x:0:0:root:/root:/bin/bash\n")},
	}
	original := models.BuildFS(embedFS)

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			clone := models.CloneFS(original)
			h := models.Resolve(clone, "/", "/etc/hostname")
			if h == nil || h.Content != "mx1\n" {
				t.Error("clone produced incorrect result")
			}
			// Mutate clone to verify isolation.
			h.Content = "mutated"
		}()
	}
	wg.Wait()

	// Original must be intact.
	h := models.Resolve(original, "/", "/etc/hostname")
	if h.Content != "mx1\n" {
		t.Errorf("original mutated after concurrent clones: %q", h.Content)
	}
}

// --- Log channel tests ---

func TestLogChannelDelivery(t *testing.T) {
	logCh := make(chan models.SessionLog, 10)
	state := &ShellState{
		CWD:       "/root",
		User:      "root",
		SessionID: "test-session",
		IP:        "192.168.1.100",
		LogCh:     logCh,
	}

	state.SendLog("whoami")
	state.SendLog("ls /etc")

	if len(logCh) != 2 {
		t.Fatalf("expected 2 log entries, got %d", len(logCh))
	}

	entry := <-logCh
	if entry.Command != "whoami" {
		t.Errorf("first log command: %q", entry.Command)
	}
	if entry.SessionID == nil || *entry.SessionID != "test-session" {
		t.Errorf("session ID: %v", entry.SessionID)
	}
	if entry.IP != "192.168.1.100" {
		t.Errorf("IP: %q", entry.IP)
	}
}

func TestLogChannelNilSafe(t *testing.T) {
	state := &ShellState{
		CWD:  "/root",
		User: "root",
		// LogCh intentionally nil.
	}
	// Must not panic.
	state.SendLog("test")
}

func TestLogChannelConcurrent(t *testing.T) {
	logCh := make(chan models.SessionLog, 1000)
	state := &ShellState{
		CWD:       "/root",
		User:      "root",
		SessionID: "test-concurrent",
		IP:        "10.0.0.1",
		LogCh:     logCh,
	}

	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			state.SendLog("concurrent-cmd")
		}()
	}
	wg.Wait()

	if len(logCh) != 100 {
		t.Errorf("expected 100 log entries, got %d", len(logCh))
	}
}

// --- Concurrent session simulation ---

func TestConcurrentSessions(t *testing.T) {
	embedFS := fstest.MapFS{
		"rootfs/etc/hostname":  &fstest.MapFile{Data: []byte("mx1\n")},
		"rootfs/etc/passwd":    &fstest.MapFile{Data: []byte("root:x:0:0:root:/root:/bin/bash\n")},
		"rootfs/root/.bashrc":  &fstest.MapFile{Data: []byte("# ~/.bashrc\n")},
		"rootfs/root/.profile": &fstest.MapFile{Data: []byte("# ~/.profile\n")},
	}
	baseFS := models.BuildFS(embedFS)

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			logCh := make(chan models.SessionLog, 64)

			state := &ShellState{
				CWD:       "/root",
				FS:        models.CloneFS(baseFS),
				User:      "root",
				Processes: NewProcessTable(),
				LogCh:     logCh,
				SessionID: "session-test",
				IP:        "10.0.0.1",
				TTY:       "pts/0",
			}

			// Drain logs.
			go func() {
				for range logCh {
				}
			}()

			// Simulate a session: add shell, run commands, remove shell.
			shellPID, err := state.Processes.Add("root", "pts/0", "Ss", "09:22", "-bash")
			if err != nil {
				t.Errorf("session %d: Add shell failed: %v", id, err)
				close(logCh)
				return
			}

			Execute("ls /etc", state)
			Execute("cat /etc/hostname", state)
			Execute("cd /tmp", state)
			Execute("pwd", state)
			Execute("ps aux", state)
			Execute("w", state)

			state.Processes.Remove(shellPID)
			state.SendLog(models.EventDisconnected)
			close(logCh)
		}(i)
	}
	wg.Wait()
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && searchString(s, substr)
}

func searchString(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
