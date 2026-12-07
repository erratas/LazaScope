# LazaScope: Architecture

> High-level technical truth. Names used here are the names used everywhere else; do not
> invent parallel vocabulary. Update in the same change as the thing it describes.

## Overview
One Go module (`lazascope`, Go 1.25, no cgo, no third-party dependencies). A look runs in
three layers:

```
collectors (per OS)  ->  model.Snapshot  ->  rules + view  ->  outputs
internal/<area>/*_windows.go   internal/model   internal/rules,    winui window (Windows only)
(Linux: *_linux.go, planned)                    internal/view      lazascope-cli text
                                                                   report: .html / .txt / .json
```

Collectors fill `model.Snapshot` and record a `model.Gap` for anything they cannot read. The
model, rules, view, report, compare and detect packages carry no build tag and compile and pass
their tests on Linux today (checked 2026-12-06 with `go test` on these packages).

## Components and repositories
| Component | Responsibility | Tech | Owner |
| --- | --- | --- | --- |
| `cmd/lazascope` | Desktop program, own Win32 window and tray | Go, `internal/winui` | Alex |
| `cmd/lazascope-cli` | Terminal and script use: lists, `report <file>` (.html/.txt/.json), `compare`, `health` | Go | Alex |
| `cmd/verify` | Proves on a real PC that detections fire | Go | Alex |
| `internal/scan` | Runs the collectors for one look, ties results together | Go, Windows only today | Alex |
| Collectors (`startup`, `procs`, `netconn`, `protect`, `privacy`, `health`, `history`, `services`, `browsers`, `wallets`, ...) | Read one area of the PC | Go, Windows only today | Alex |
| `internal/model` | The facts of a look | Go, portable | Alex |
| `internal/rules`, `internal/detect` | Decide what is worth a second look, and why | Go, portable | Alex |
| `internal/view`, `internal/report` | Lay a look out as pages; write it as a file | Go, portable | Alex |
| `internal/serve` | `lazascope-cli serve`: the report as a live web page on 127.0.0.1 only, token-locked, with re-scan, downloads, live watch (server-sent events) and hand-over to an elevated copy | Go, portable | Alex |
| Misty OS GUI tab | LazaScope subtab in the Misty OS GUI (:8800); `services/gui/lazascope_tab.py` starts serve and embeds it | lives in `erratas/misty-os-bridge` | Alex |

## Data flow
`scan.Run(parts)` calls each collector, which reads Windows (registry, WMI, event logs, Task
Scheduler, services, file signatures) and fills `model.Snapshot`. `rules` judges the snapshot
into findings; `view` turns snapshot and findings into pages; the window, the CLI or `report`
show or save them. Planned: the Misty GUI tab reads a `.json` report written by
`lazascope-cli report`.

## Tech stack and tools
Go 1.25 standard library only. Windows APIs through `internal/sysdll` (loads system DLLs from
Windows' own folder only), `internal/com`, `internal/wmi`, `internal/reg`, `internal/eventlog`.
VirusTotal over HTTPS, only when the user supplies a key and asks.

## Deployment and environments
Portable single executables; nothing to install, no administrator rights needed (fewer facts
without them, each stated as a Gap). Built with `build.cmd` / `scripts/build.ps1` on Windows,
or cross-compiled with `GOOS=windows GOARCH=amd64 go build ./cmd/...`. Targets: E15 (Windows)
now; Venus (Kubuntu) once Linux collectors exist. Release packaging: `scripts/package.ps1`.

## Boundaries and contracts
- Collector to model: `model.Snapshot` and `model.Gap` (internal/model/model.go).
- LazaScope to Misty GUI: the `.json` report from `lazascope-cli report <file>.json`
  (internal/report). Its exact shape is pinned by the Misty-tab RFC, not here.

## Cross-cutting concerns
Read-only: no collector may change the PC. No network use except VirusTotal on request.
Honesty: an unreadable fact is a Gap with a reason, never a guess or a zero.

## Local development
- Build for Windows: `GOOS=windows GOARCH=amd64 go build -o out/ ./cmd/...`
- Test the portable packages (any OS): `go test ./...`
- Type-check everything for Windows from Linux: `GOOS=windows go vet ./...`
- Format check: `gofmt -l .`

## Code map
The repo keeps its own structure: `cmd/` for programs, `internal/<area>/` per subject, with
OS-specific files named `*_windows.go` (and `*_linux.go` to come). See CODEMAP.md.
