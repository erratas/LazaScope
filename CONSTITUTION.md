# LazaScope: Constitution

> The non-negotiable rules. Every RFC, spec and pull request is checked against this. If a
> change conflicts with it, stop and say so; amend it deliberately instead of working around it.
> Keep it short: a rule that cannot be checked is a wish.

**Version:** 1.0.0 · **Ratified:** 2026-12-07 (proposed by Claude from Alex's stated rules; pending Alex's approval)

## Principles
1. Read-only. A collector only reads; no code path stops a process, writes the registry, edits a unit file or changes a setting.
2. Honest output. A fact that cannot be read becomes a `model.Gap` with a reason; never a guessed value, a placeholder or a zero standing in for "unknown".
3. One model, many systems. Windows and Linux collectors fill the same `model.Snapshot`; rules, pages and reports stay shared.
4. Local first. Nothing leaves the machine unless the user asks (VirusTotal with their own key is the only network path).
5. Full parity is the goal. Every area that exists on Windows gets a Linux reader, or a written reason it cannot exist on Linux.

## Guardrails (things that must never happen)
- No change to the PC from any LazaScope code.
- No API key, token or password written into a file in this repo.
- No third-party Go dependency without Alex's approval.
- No Windows-only file without the `_windows.go` suffix or a `//go:build windows` tag, and no Linux-only file without `_linux.go`.

## Quality gates (what "done" means)
- `gofmt -l .` prints nothing; `go vet ./...` and `GOOS=windows go vet ./...` pass; `go test ./...` passes on Linux.
- A new Linux reader is run on Venus (Kubuntu) and its output compared with what the system shows, before it is called done.

## Amendments
_None yet._
