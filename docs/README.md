# SSH Honeypot

A lightweight SSH honeypot written in Go that emulates a Raspberry Pi 4 running Debian 12 (Bookworm). It accepts `root/root` credentials and presents a realistic shell environment with a virtual filesystem, logging all attacker activity.

## Architecture

```
main.go          — Entry point, wires embed + logger + networking
rootfs.go        — go:embed directive for rootfs/ content
rootfs/          — Editable fake filesystem content files

networking/      — SSH server, connection handling, config
session/         — Shell PTY loop, command handlers, ShellState
models/          — FSEntry virtual filesystem tree, JSON-lines logger
```

## Packages

### `models`
- **FSEntry**: Virtual filesystem tree (directories, files, permissions, ownership)
- **BuildFS(embed.FS)**: Constructs the full Pi filesystem and loads content from embedded files
- **Resolve()**: Path resolution with `.` / `..` / relative support
- **FormatLS()**: Generates realistic `ls` / `ls -la` output
- **Logger**: Thread-safe JSON-lines logger (timestamp, session_id, IP, username, command)

### `session`
- **ShellState**: Per-session state (CWD, filesystem root, user)
- **ServeShell()**: PTY byte-by-byte input loop (handles Enter, Backspace, Ctrl-C/D/U)
- **HandleSession()**: SSH request dispatcher (pty-req, shell, exec)
- **Execute()**: Command parser and handler dispatch
- **Command handlers**: `ls`, `cat`, `cd`, `pwd`, `echo`, `uname`, `ps`, `free`, `df`, `env`, `ip`, `ifconfig`, `lscpu`, `lsblk`, `vcgencmd`, `wget`, `curl`, `history`, and more

### `networking`
- **Server**: SSH server setup with host key and auth config
- **ListenAndServe()**: Accept loop dispatching connections
- **HandleConnection()**: SSH handshake, IP extraction, channel dispatch

## Fake Filesystem

File contents live in `rootfs/` and are embedded at compile time via `go:embed all:rootfs`. Edit files there to change what `cat /etc/passwd` etc. returns. The `all:` prefix ensures dotfiles (`.bashrc`, `.profile`) are included.

## Building & Running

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

## Logging

All commands are logged to `honeypot.log` as JSON-lines:

```json
{"timestamp":"2026-02-14T09:44:12Z","session_id":"a1b2c3d4-e5f6-7890-abcd-ef1234567890","ip":"192.168.1.100","username":"root","command":"cat /etc/passwd"}
```

Each SSH connection is assigned a UUID v4 session ID, so all commands from the same session can be correlated.

## Supported Commands

| Command | Behavior |
|---------|----------|
| `ls`, `ls -la /path` | Lists virtual filesystem entries |
| `cat /path` | Shows file content from embedded rootfs |
| `cd /path`, `pwd` | Changes and prints working directory |
| `whoami`, `id`, `hostname` | Static identity responses |
| `uname -a`, `arch` | System info |
| `ps aux`, `free`, `df` | Process/memory/disk info |
| `ifconfig`, `ip addr` | Network config |
| `mkdir`, `rm`, etc. | Returns "Read-only file system" |
| `wget`, `curl` | Fake DNS resolution failure |
| `exit`, `logout` | Closes session |
