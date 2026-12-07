# LazaScope, Project

> Business context, not technical detail. Written for a new teammate, a stakeholder, or an
> agent that needs to know *why* this exists. Technical shape lives in ARCHITECTURE.md.
> Never guess a fact here: ask the user.

## What this is
LazaScope is a free, portable, read-only program that shows what a PC is doing (what starts
by itself, what runs, what is connected, how it is protected, who can get in, how the hardware
is holding up) and explains anything worth a second look, in plain English. This repository
is Alex's fork (`erratas/LazaScope`), which he is making part of Misty OS.

## Who it is for
Alex and Misty OS, his personal, local-first AI operating system. Today LazaScope only runs on
64-bit Windows 10 and 11 and has its own Windows-only window. Alex needs it on his Windows
laptop (E15) and on his Kubuntu machine (Venus), inside the Misty OS GUI.

## Why now / what success looks like
Alex wants LazaScope "in its fullest, not bits and pieces":
1. Installed and working on Windows (E15).
2. Integrated in the Misty OS GUI as one web interface, the same on Windows and Linux.
3. Fully working on Kubuntu (Venus): every area LazaScope covers on Windows has a Linux
   reader that fills the same data, or says plainly why it cannot.

## Scope
**In scope:** building and installing LazaScope on Windows; a web interface for the Misty OS
GUI that shows every LazaScope page; Linux (Kubuntu) readers for every area, written in Go in
this fork, next to the Windows ones; Linux rules where Windows rules do not apply.
Order (Alex, 2026-12-06): Windows and the Misty tab first, then Linux one area at a time.
**Explicitly out of scope:** changing anything on the PC. LazaScope reads and explains; it
never stops a program, deletes an entry or switches a setting (its own founding rule).
Removing the existing Windows window: it stays as an extra.

## Who works on what
| Person | Role | Owns / ask them about | Contact (email / chat handle) |
| --- | --- | --- | --- |
| Alex | Owner, requester, approver, deployer | Scope, priorities, approvals, installing on E15 and Venus | Misty bridge (COMMS) |
| Claude seats (Opus, Dispatch, Fable), working for Alex | Implementer | Go code, tests, the Misty tab | Misty bridge (COMMS) |

## Stakeholders and decision makers
Alex signs off on scope, approvals and every install.

## Repositories in this product
- `erratas/LazaScope`, this repo: the inspector, its CLI, report and (new) Linux readers. Owner: Alex.
- `erratas/misty-os-bridge` (private), Misty OS, including the GUI that will host the LazaScope tab. Owner: Alex.

## Glossary
- **Look:** one full read of a PC by LazaScope (a scan), saved as a report.
- **Area:** one part of a look: protection, start-up, running, connections, accounts, health.
- **Gap:** something LazaScope could not read, stated as such instead of guessed.
- **Misty OS GUI:** the web interface of Misty OS where the LazaScope tab will live.
- **E15:** Alex's Windows laptop. **Venus:** Alex's Kubuntu machine (AMD 780M iGPU, 64 GB RAM).
