# Go govulncheck Report Viewer

Inspect Go `govulncheck -json` vulnerability reports locally with zero network calls. Works 100% offline in Cursor, Windsurf, VSCodium, Trae, and VS Code.

The official Go `govulncheck` scanner emits multi-object JSON streams packed with OSV advisories, module versions, and call-stack traces. Reading those streams in a plain text editor slows down triage. This viewer parses `govulncheck` output in pure JavaScript and separates symbol-reachable vulnerabilities from unused imports without uploading private module paths or CI artifacts to any external service.

![Go govulncheck Report Viewer showing OSV advisories, reachable symbol call stacks, affected modules, and fixed versions](images/screenshot.png)

## What it opens

- Go `govulncheck -json` reports saved as `*.govulncheck.json`, `govulncheck.json`, or `govulncheck-report.json`.
- Any `.json` vulnerability stream via right-click Open in Go govulncheck Report Viewer.

## The free part

- Summary bar displays Go toolchain version, reachable symbol call count, imported package count, affected module count, and audit error totals.
- Advisories table ranks every finding with severity badges (`CRIT`, `HIGH`, `WARN`, `INFO`), module versions, reachability status, and recommended fixed versions.
- Reachable calls view isolates vulnerabilities where your code directly invokes a vulnerable symbol or lacks an upstream fix.
- Modules view groups advisories by Go module path so upgrade targets stand out right away.
- Findings view flags reachable symbols, standard library vulnerabilities, exposed CVEs, and modules with no fix listed.

## The Pro tools, with 1 free try

Pro adds audit, diff, and export commands directly in the viewer toolbar and Command Palette. Run a Markdown vulnerability risk audit for one report or a folder of reports, compare two `govulncheck` builds in Markdown to isolate new and resolved advisories, or export Markdown and CSV vulnerability inventories locally. Your first try of each Pro tool is free. One Zovo Pro key covers all 360+ offline extensions, $19 Personal or $59 Team of 5 (11.80 per seat) with a PDF receipt for company expense budgets (`https://license.zovo.one/buy`).

Open VSX / PayPal & Cards (29 USD one-time via GitHub Sponsors): https://github.com/sponsors/theluckystrike?frequency=one-time&amount=29

## Why not open govulncheck.json as raw text

A single `govulncheck -json ./...` run emits nested OSV records and repeated trace frames across thousands of lines. Opening the file in this viewer highlights reachable symbols, call sites, and upgrade versions in one second.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-govulncheck-viewer/](https://vscode.zovo.one/extensions/zovo-govulncheck-viewer/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), check team licensing at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/), or view [Zovo Pro](https://vscode.zovo.one/pro/).

## Related Offline Zovo Tools

- [Go gosec Security Report Viewer](https://open-vsx.org/extension/zovo/zovo-gosec-report-viewer)
- [Go Mod Graph Viewer](https://open-vsx.org/extension/zovo/zovo-go-mod-graph-viewer)
- [Go Coverprofile Viewer](https://open-vsx.org/extension/zovo/zovo-go-coverprofile-viewer)
