---
id: RFC-0001
title: LazaScope everywhere (Windows install, Misty OS GUI tab, full Kubuntu port)
status: draft
classification: api
signoffs_required: 2
requested_by: Alex
request_source: Claude chat with Alex, 2026-12-06 ("install it on windows, integrate it in Misty OS GUI, FULLY COMPATIBLE with linux, in its fullest")
owner: Alex
supersedes: []
related_rfcs: []
author: Claude (Opus seat), for Alex
created: 2026-12-07
support: [Alex]
---

# RFC-0001: LazaScope everywhere

## 1. Summary
Make Alex's fork of LazaScope a full part of Misty OS on both of his machines. Windows comes
first: build it, keep it portable in the Misty folder, and add a LazaScope tab to the Misty OS
GUI. The tab embeds a new `lazascope serve` command that serves every LazaScope page as a web
page on localhost. Then Kubuntu, one area at a time: Linux readers written in Go next to the
Windows ones, filling the same data model, so the same rules, pages, reports and web tab work
on Venus. Done means parity: every Windows area has a Kubuntu reader, or the nearest Linux
equivalent with a plain note of what differs.

## 2. The need
**User scenario:** Alex wants to see what his PCs are doing (what starts, runs, connects, how
they are protected, who can get in, hardware health) from inside Misty OS, on his Windows
laptop (E15) and his Kubuntu machine (Venus). Today LazaScope runs only on Windows, in its own
Win32 window, outside Misty.
**Done means:**
1. On E15, the Misty OS GUI (port 8800) has a LazaScope tab showing every LazaScope page,
   including the live watch, served by `lazascope serve`.
2. On Venus, the same tab shows every area filled by Linux readers, each proven by planted
   test cases.
3. Anything LazaScope cannot read (rights, missing tool) is listed as such, with a button to
   read again as administrator or root.

## 3. Interview record
| # | Question | Answer | Effect |
| --- | --- | --- | --- |
| 1 | What is wanted? (user's words, 2026-12-06) | Install LazaScope on Windows, integrate it in the Misty OS GUI, make it fully compatible with Linux, "in its fullest, not bits and pieces". | Confirmed |
| 2 | Which Linux does Venus run? | Kubuntu | Confirmed |
| 3 | Interface on both systems? | One web UI in the Misty OS GUI on Windows and Linux; the Win32 window stays as an extra | Confirmed |
| 4 | Where does the Linux code live? | Go, in this LazaScope fork, next to the Windows readers | Confirmed |
| 5 | Order of work? | Windows and the Misty tab first, then Linux one area at a time | Confirmed |
| 6 | Where does the working copy live? | Build and test in the cloud session, push a branch to erratas/LazaScope, mirror into the Misty folder | Confirmed |
| 7 | Who is responsible? | Alex owns, requests, approves and deploys; Claude seats implement | Confirmed |
| 8 | Folder structure? | Keep LazaScope's own (`internal/<area>/*_windows.go`, `*_linux.go`) | Confirmed |
| 9 | Quality tools? | Keep Go's own: gofmt, go vet (Linux and Windows), go test | Confirmed |
| 10 | How does the Misty GUI get the pages? | LazaScope serves its own pages (`lazascope serve` on localhost); the Misty tab embeds it. All pages including the live watch; one codebase for both systems. | Confirmed; Doc update (ARCHITECTURE: new `serve` component and the localhost contract) |
| 11 | Admin / root rights? | Runs as a normal user, lists what it could not read, and offers a button to read again as administrator (Windows) or root (Linux). | Confirmed |
| 12 | Which Misty GUI hosts the tab? | First answer "main Misty GUI on :8899" was given against a wrong option text from Claude (8899 is Misty Control, not the Misty OS GUI). Re-asked with corrected facts. | Tension (resolved by #12b) |
| 12b | Corrected: Misty OS GUI = :8800 (`_BRIDGE/CODES LOL/misty-os/services/gui/server.py`), Misty Control = :8899 (`_BRIDGE/MISTY-ONE/_control.py`). Which hosts the tab? | Misty OS GUI on port 8800, a LazaScope tab next to Telemetry | Confirmed; Doc update (ARCHITECTURE: Misty tab location) |
| 13 | Windows install? | Portable, inside the Misty folder, started by the Misty GUI; no installer | Confirmed |
| 14 | What counts as "known maker" on Kubuntu? | Files from an installed apt package that pass dpkg's checksum check | Confirmed; Tension with snaps, resolved by #18 |
| 15 | Live "watch programs start" on Kubuntu? | Both: kernel process events when running as root, polling /proc each second otherwise | Confirmed |
| 16 | What does Protection cover on Kubuntu? | Firewall (ufw / nftables), AppArmor, disk encryption (LUKS) and automatic security updates, antivirus (ClamAV) if present | Confirmed |
| 17 | Support after release? | Alex is the contact; Claude seats fix issues raised on COMMS | Confirmed |
| 18 | Kubuntu ships Firefox as a snap; count signed store snaps as known maker? | Yes, snaps verified by snapd's store signature count as known maker. Flatpak and AppImage stay "unknown maker". | Confirmed |
| 19 | Pages with no exact Linux twin (camera/mic history, what ran lately, antivirus content scan)? | Show the nearest Linux equivalent (e.g. who has the camera or microphone open now; app starts from the journal), and say on the page what differs from Windows | Confirmed |
| 20 | What does "Accounts and remote access" cover on Kubuntu? | Admin (sudo) users and sudoers rules; SSH server and authorized keys; remote desktop (xrdp, VNC, KDE Connect / krfb); login history including failed attempts | Confirmed |
| 21 | How is the Linux side proven? | Extend `cmd/verify`: plant harmless test items on Venus and check LazaScope flags each | Confirmed |

### Read-back
- **Confirmed:** Windows first (portable build in the Misty folder, LazaScope tab in the Misty OS GUI on port 8800 embedding `lazascope serve`); then a full Kubuntu port in Go, area by area, in this fork; unprivileged by default with a read-again-elevated button; Kubuntu mappings for trust (apt + signed snaps), live watch (kernel events as root, /proc polling otherwise), protection, accounts and pages without a twin; proof by planted test cases on Venus; Alex owns and supports, Claude seats build.
- **Tensions:** #12 (wrong option text) and #14 (snaps) were raised and resolved by #12b and #18. None open.
- **Open decisions:** None.
- **Docs to update after approval:** ARCHITECTURE.md (the `serve` component, the localhost contract, Linux collectors, the Misty tab location); CODEMAP.md (new `_linux.go` files and the `serve` command); Misty side: the GUI's own docs when the tab lands.

## 4. Proposal
**Stage 1, Windows.**
- Build `lazascope.exe`, `lazascope-cli.exe` and `verify.exe` from the fork; place them under the Misty folder.
- Add `lazascope serve`: a localhost-only web server that renders the existing `internal/view` pages and `internal/report` HTML as live pages, with search, re-scan, the live watch (streamed), compare and report download.
  - It binds 127.0.0.1 on a fixed, configurable port.
  - It requires a per-start random token in the URL, so other local pages cannot drive it.
  - It never changes the PC.
- Add a LazaScope tab to the Misty OS GUI (:8800). It starts `lazascope serve` if needed and embeds it. When serve is down, the tab says so instead of showing an empty frame.

**Stage 2, Kubuntu, one area at a time, each with planted tests in `cmd/verify`.** Each line is an area and its Linux readers:
- **Running programs:** /proc.
- **Connections:** /proc/net plus socket owners.
- **Start-up:** systemd system and user units, cron and anacron, XDG autostart, shell profile files, udev rules, kernel modules.
- **Protection:** ufw/nftables, AppArmor, LUKS, unattended-upgrades, ClamAV if present.
- **Accounts:** sudo/admin groups and sudoers; sshd config and authorized_keys; xrdp, VNC and KDE Connect/krfb; login history including failed attempts.
- **Health:** the journal's previous boots for unclean shutdowns, kernel machine-check (MCE) and memory-error (EDAC) reports, disk errors and SMART results when available, disk space, uptime.
- **Known maker:** dpkg package ownership with checksum check; snapd store signatures.
- **History:** journal app starts, plus the downloaded-file mark where the browser sets one.
- **Browser extensions, wallets, recovery phrases:** Linux profile paths.
- **Camera and microphone:** who has /dev/video* or the audio devices open now.
- **Live watch:** kernel process events when running as root, /proc polling otherwise.

`scan.Run` gains a Linux build. Linux-specific rules are added where a Windows rule does not
apply, in the same plain-English style. The Win32 window stays Windows-only.

## 5. Alternatives considered
- **Misty redraws every page from JSON reports.** Rejected: there would be two UIs to keep in step, and the live watch would be lost.
- **Embed the static HTML report.** Rejected: it is a snapshot only, with no live watch, search or re-scan.
- **Run the Windows build under Wine on Linux.** Rejected: it would inspect Wine's fake Windows, not Kubuntu.
- **Rewrite in Python inside Misty.** Rejected: it throws away the 61 tested rules and the report code.
- **An always-elevated service.** Rejected: a root or admin web server is a larger risk than an elevate button.

## 6. Risks and objections
- **Size.** About 72 Windows-only files cover the areas. A full Linux port is large, which is why it ships area by area, each proven.
- **Local web server attack surface.** Mitigated by binding 127.0.0.1 only, a per-start token, no write actions, and no cross-origin access beyond the Misty GUI origin.
- **Rules tuned for Windows may misfire on Linux.** Each Linux area ships with planted true positives and a clean-run check on Venus.
- **Root-only facts.** Without root some facts stay unread. They are always listed as gaps, never hidden.
- **The Misty OS GUI is large (server.py is over 13,000 lines) and has many uncommitted changes that are Alex's.** The tab is added as one small, separate change. Alex's uncommitted work is never committed by us.
- **Fork drift from upstream (kimineechan/LazaScope).** Linux files are additive (`_linux.go`), so upstream merges stay simple.

## 7. Impact
**Repos touched:** erratas/LazaScope (serve command, Linux readers, rules, verify); erratas/misty-os-bridge (the Misty OS GUI tab, launching serve). Relation: independent new capability; no existing spec is amended.
**Constitution check:**
- Read-only: serve has no write actions.
- Honest output: unread facts become gaps.
- One model: Linux fills `model.Snapshot`.
- Local first: localhost only.
- Full parity: area-by-area plan with proof.
**Cost / performance / security notes:**
- No new paid services and no new Go dependencies planned. Kernel process events use the standard library's syscall package.
- Serve listens on loopback only.

## 8. Cross-repo contract
The Misty OS GUI to `lazascope serve`:
- **Address:** `http://127.0.0.1:<port>/?t=<token>`. The default port is fixed in the spec and can be overridden by a flag. Serve prints one JSON line on start: `{"url": "...", "port": N, "pid": N}`.
- **Health:** `GET /health?t=<token>` returns `{"ok": true, "version": "...", "elevated": bool, "os": "windows"|"linux"}`.
- **Failure:** if serve cannot bind its port it exits non-zero with a one-line reason. The tab then shows "LazaScope is not running" plus that reason, never an empty frame.
- **Versioning:** the contract version is the LazaScope version. The tab shows it.

## 9. Out of scope
- Changing anything on the PC (LazaScope stays read-only).
- Removing or porting the Win32 window to Linux.
- Fixing the stale Misty vitals overlay (`HERMES-OUT/local-telemetry.json`). That is a separate bug.
- Other Linux distributions than Kubuntu. They may work, but are not tested or promised.
- Flatpak and AppImage as "known maker".

## 10. Open questions
_None._
