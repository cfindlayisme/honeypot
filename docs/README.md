# SSH Honeypot

A lightweight SSH honeypot written in Go that emulates a Raspberry Pi 4 running Debian 12 (Bookworm). It accepts `root/root` credentials and presents a realistic shell environment with a virtual filesystem, logging all attacker activity.

## Architecture

```
main.go          — Entry point, wires embed + logger + networking
rootfs.go        — go:embed directive for rootfs/ content
rootfs/          — Editable fake filesystem content files

networking/      — SSH server, connection handling, config
session/         — Shell PTY loop, command handlers, ShellState, ProcessTable
models/          — FSEntry virtual filesystem tree, CloneFS, JSON-lines logger
```

## Packages

### `models`
- **FSEntry**: Virtual filesystem tree (directories, files, permissions, ownership)
- **BuildFS(embed.FS)**: Constructs the full Pi filesystem and loads content from embedded files
- **CloneFS()**: Deep-copies a filesystem tree so each session gets an independent copy
- **Resolve()**: Path resolution with `.` / `..` / relative support
- **FormatLS()**: Generates realistic `ls` / `ls -la` output
- **Logger**: Thread-safe JSON-lines logger (timestamp, session_id, IP, username, command)
- **LogEntry()**: Writes a pre-built SessionLog entry (used by the log-drain goroutine)

### `session`
- **ShellState**: Per-session state (CWD, filesystem root, user, process table, log channel, session metadata)
- **ProcessTable**: Thread-safe fake process table tracking system daemons and user commands, with a per-session 128KB memory budget
- **ServeShell()**: PTY byte-by-byte input loop (handles Enter, Backspace, Ctrl-C/D/U) with 10-minute idle timeout and 64KB line buffer limit
- **HandleSession()**: SSH request dispatcher (pty-req, shell, exec) with clean teardown
- **Execute()**: Command parser and handler dispatch (enforces a 64KB max command length)
- **Command handlers**: `ls`, `cat`, `cd`, `pwd`, `echo`, `uname`, `ps`, `free`, `df`, `env`, `ip`, `ifconfig`, `lscpu`, `lsblk`, `vcgencmd`, `wget`, `curl`, `history`, `w`, and more

### `networking`
- **Server**: SSH server setup with host key and auth config
- **ListenAndServe()**: Accept loop dispatching connections
- **HandleConnection()**: SSH handshake, per-session rootfs clone, process table, log channel, and goroutine lifecycle

## Session Isolation

Each SSH session channel runs in its own goroutine with:
- **Cloned filesystem**: `models.CloneFS()` deep-copies the template rootfs so file mutations in one session don't affect others
- **Independent process table**: `session.NewProcessTable()` provides per-session fake process tracking with a 128KB memory limit
- **Log channel**: A buffered `chan models.SessionLog` sends log entries to a drain goroutine that writes to the shared logger, keeping I/O off the session goroutine
- **Clean teardown**: On disconnect (normal exit, Ctrl-D, idle timeout, or network error), the shell process is removed from the process table, a `<disconnected>` event is logged, and the channel is closed
- **Idle timeout**: Sessions are automatically disconnected after 10 minutes of inactivity
- **Input limits**: Line buffer capped at 64KB (prevents memory exhaustion from data without newlines) and command length capped at 64KB

## Fake Filesystem

File contents live in `rootfs/` and are embedded at compile time via `go:embed all:rootfs`. Edit files there to change what `cat /etc/passwd` etc. returns. The `all:` prefix ensures dotfiles (`.bashrc`, `.profile`) are included.

### Command Binaries on the Filesystem

All registered commands exist as executable files in the appropriate bin directories (`/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`), matching a real Debian 12 layout. Commands can be invoked by their full path (e.g. `/usr/bin/ls`, `/sbin/ifconfig`) or relative path (e.g. `./ls` from `/usr/bin`). Running `ls /usr/bin` shows the expected list of binaries with realistic file sizes and permissions.

## Installation

### From .deb package (Debian/Ubuntu)

Download the latest `.deb` for your architecture from [GitHub Releases](https://github.com/cfindlayisme/honepot/releases):

```bash
# amd64
sudo dpkg -i honeypot_*.deb

# Or install with dependencies
sudo apt install ./honeypot_*.deb
```

The package will:
- Install the binary to `/usr/sbin/honeypot`
- Create a `honeypot` system user
- Create the data directory at `/var/lib/honeypot`
- Install and enable a systemd service that starts automatically

### Managing the service

```bash
# Check status
sudo systemctl status honeypot

# View logs
sudo journalctl -u honeypot -f

# Restart
sudo systemctl restart honeypot

# Stop
sudo systemctl stop honeypot
```

Honeypot data (host key, session log) is stored in `/var/lib/honeypot/`.

### Uninstall

```bash
# Remove (keeps data in /var/lib/honeypot)
sudo apt remove honeypot

# Remove and purge all data
sudo apt purge honeypot
```

## Building & Running (from source)

```bash
# Generate host key (first time only)
ssh-keygen -t ed25519 -f host_key -N ''

# Build
go build -o honeypot .

# Run
./honeypot   # listens on :2222

# Connect
ssh root@localhost -p 2222   # password: root
```

## CI/CD

Every push to `main` automatically:
1. Runs tests
2. Generates a calendar-based version (`YYYY.MM.DD.HHMM`)
3. Builds `.deb` packages for amd64 and arm64
4. Creates a GitHub Release with the packages and commit messages

## Logging

All commands are logged to `honeypot.log` as JSON-lines:

```json
{"timestamp":"2026-02-14T09:44:12Z","session_id":"a1b2c3d4-e5f6-7890-abcd-ef1234567890","ip":"192.168.1.100","username":"root","command":"cat /etc/passwd"}
```

Each SSH connection is assigned a UUID v4 session ID, so all commands from the same session can be correlated. Session lifecycle events (`<connected>`, `<disconnected>`, `<idle-timeout>`, `<ctrl-d>`) are also logged.

## Supported Commands

| Command | Behavior |
|---------|----------|
| `ls`, `ls -la /path` | Lists virtual filesystem entries (bin dirs show command binaries) |
| `cat /path` | Shows file content from embedded rootfs |
| `cd /path`, `pwd` | Changes and prints working directory |
| `whoami`, `id`, `hostname` | Static identity responses |
| `uname -a`, `arch` | System info |
| `ps aux`, `w` | Dynamic process list from per-session process table |
| `free`, `df` | Memory/disk info |
| `ifconfig`, `ip addr` | Network config |
| `mkdir`, `rm`, etc. | Returns "Read-only file system" |
| `wget`, `curl` | Fake DNS resolution failure |
| `whereis`, `which`, `type` | Searches bin dirs for command locations dynamically |
| `exit`, `logout` | Closes session |
| `/usr/bin/<cmd>`, `./cmd` | Path-based command invocation |
