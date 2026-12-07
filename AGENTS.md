# AGENTS.md — workspace of LazaScope

Instructions for coding agents. Humans: read PROJECT.md first.

## Read before you write anything
1. `PROJECT.md` — what we build and why, and who to ask.
2. `ARCHITECTURE.md` — the boxes and their names.
3. `CONSTITUTION.md` — non-negotiable rules.
4. `CONTRACTS/` — what each repo promises the others.
5. `DECISIONS/` — RFCs (proposals, approved or not) and the ADRs they left behind.

## Tooling defaults
- Python repos use `uv` (`uv add`, `uv sync`, `uv run`) — never `pip`. Each repo commits its own `uv.lock`.
- Each repo records its code layout (`groundwork.py layout`, run inside it): the GroundWork standard folders, or "keep" —
  its own structure, where new code follows the existing patterns. Follow what the repo recorded.

## Code quality
Run `groundwork.py verify` after every change (it runs the commands below) and fix what fails. Never weaken a rule,
add an ignore comment or skip a test to make it pass; an ignore needs a reason on the same line.

- format: `gofmt -l .`
- lint: `go vet ./... && GOOS=windows go vet ./...`
- types: `GOOS=windows go vet ./...`
- test: `go test ./...`

1. Reuse before writing: look in CODEMAP.md and search for an existing function first. Never copy-paste a block.
2. Make the smallest change that meets the spec. No speculative abstractions, options or layers.
3. Never swallow errors (no empty catch, no blind `except Exception`). Handle them at the entry point.
4. Validate input where it enters (routes, commands, consumers). Parameterised SQL only; no shell built from input.
5. Add a dependency only with the package manager, after checking it exists and is maintained; prefer what is already used.
6. Comments say why, never what. No commented-out code; no TODO without a tracked item.
7. Names come from the domain (PROJECT.md glossary); no Manager/Helper/Util names.
8. Test behaviour through public functions; mock only connectors to outside systems. A test must fail when the code is wrong.
9. Log through the project's logger, never print in core code, and never log secrets or personal data.
10. Keep files under the size limit and functions short; split by responsibility.

## Working across repos
- This is the **workspace**: it owns boundaries. Each repo owns its craft.
- Stay in the repo you were asked about. A change that needs another repo is a conversation,
  not a quiet cross-repo edit — say what the other repo needs and let the user decide.
- Anything two repos must agree on is settled here first (RFC, then CONTRACTS/), then built
  in each repo against a pinned contract version.

## Process (enforced by the groundwork plugin)
Interview → RFC → human approval → spec → plan → tasks → evals → implement → handover.
You cannot approve documents; only the user can, with `/groundwork-specflow:approve`.

## Repositories
- LazaScope: this repo (`erratas/LazaScope`): the inspector, its CLI and reports.
- misty-os-bridge: `erratas/misty-os-bridge` (private), local copy `C:\Users\Bill\Claude\Projects\Misty\_BRIDGE`: Misty OS and its GUI.

## LazaScope conventions an agent gets wrong
- OS code lives next to its siblings: `internal/<area>/<name>_windows.go`, `<name>_linux.go`. Shared logic has no build tag.
- Every collector reports what it could not read as a `model.Gap` with a reason. Never return a zero or empty value for "unknown".
- Collectors only read. Never call anything that changes the system.
- Check the Windows build from Linux with `GOOS=windows go vet ./...`; it must stay green.
- Test Linux readers on a real Kubuntu box (Venus) before calling them done.
- The writing style of user-facing text is plain English, short sentences, no jargon (see existing `internal/rules` texts). Match it.
