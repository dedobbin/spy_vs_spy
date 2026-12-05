# spy_vs_spy

> All code in this repository is AI-generated slop. It has no license and no
> copyright claim. Use at your own risk.

Watches every network connection to or from other hosts and tells you when a
program uses the network for the first time. Traffic that stays on this
machine is ignored. Linux and Windows.

## Run

```
./run.sh        # Linux (asks for sudo)
run.bat         # Windows (asks for admin)
```

The launchers install everything they need. Without root/admin it still runs,
but only polls once a second and can miss short connections.

## Arguments

| Argument | What it does |
|---|---|
| *(none)* | Show only programs that never used the network before |
| `--complete` | Live table of every connection |
| `--report` | From the log: when each new program made its first connection |
| `--list-known` | List known programs |
| `--list-unknown` | List connections whose program couldn't be identified, with time |
| `--snapshot` | Copy the log and known programs into a new folder under `snapshots/` |
| `--reset` | Delete the log and known programs, keep snapshots (`-y` skips the question) |

## Files

- `connections.log` – every connection opened and closed, plus `NEW` / `UNKNOWN` lines
- `known_programs.txt` – one executable path per line; delete a line to be told again
- `snapshots/` – created by `--snapshot`

All three stay out of git: they contain your paths and network history.
