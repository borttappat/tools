# tools

Personal security and tooling.

Each tool below has its own Nix flake, so it can be run on any Nix-capable
machine straight from GitHub, no cloning or manual dependency install
required. Add `--extra-experimental-features 'nix-command flakes'` to the
commands below if your `nix.conf` doesn't already have flakes enabled.

---

## tango

File share reconnaissance and keyword analysis tool.

Crawls SMB shares or local directory dumps, indexes file metadata, and searches
for sensitive information (credentials, API keys, secrets) across text files and
rich document formats (PDF, Word, Excel, PowerPoint via Apache Tika). Can also
pull embedded file metadata (authorship, GPS, software, timestamps) via
ExifTool with `--metadata`.

Run without cloning:

```bash
nix run "github:borttappat/tools?dir=tango" -- walk -t 10.0.0.5 -u admin -p 'pass'
```

```bash
nix run "github:borttappat/tools?dir=tango" -- talk --filetypes txt,ini,pdf,docx --metadata
```

```bash
nix run "github:borttappat/tools?dir=tango" -- local-walk /mnt/dump
```

```bash
nix run "github:borttappat/tools?dir=tango" -- local-talk /mnt/dump --filetypes pdf,docx,xlsx,txt --metadata
```

See `tango/README.md` for full usage.

---

## atlooter

Data collector for Atlassian Confluence Cloud and Jira Cloud.

Pulls pages, issues, comments, attachments, audit logs, and permissions via the
Atlassian REST APIs. All output is JSON with metadata wrapping for
integrity.

Needs one small local config file (not a clone) and credentials as env vars:

```bash
echo 'jira: {}' > jira_config.yaml
```

```bash
export JIRA_URL="https://your-domain.atlassian.net"
export JIRA_EMAIL="you@company.com"
export JIRA_TOKEN="your-api-token"
```

```bash
nix run "github:borttappat/tools?dir=atlooter#jira" -- --config jira_config.yaml --projects PROJ1 PROJ2
```

Confluence works the same way, with `confluence: {}` and `CONFLUENCE_URL`/`CONFLUENCE_EMAIL`/`CONFLUENCE_TOKEN`:

```bash
nix run "github:borttappat/tools?dir=atlooter#confluence" -- --config confluence_config.yaml --spaces DEMO DOC
```

See `atlooter/README.md` for full usage.

---

## postman-drat

CLI tools for extracting and searching data from PST/email archives and documents.

- **pst-export** - export PST/OST/PAB (Outlook) files to a clean directory structure, via `pffexport`
- **exfil** - extract text from PDF, DOCX, XLSX, PPTX, PST and grep through results

```bash
nix run "github:borttappat/tools?dir=postman-drat#pst-export" -- exchange.pst ./out
```

```bash
nix run "github:borttappat/tools?dir=postman-drat#exfil" -- -g "password" -r ./out/
```

See `postman-drat/README.md` for full usage.

---

## nessus

Nessus Professional (Tenable's official Docker image) as a reusable NixOS
module, plus a standalone launcher for any machine already running Docker.

```bash
nix run "github:borttappat/tools?dir=nessus"
```

Or as a NixOS module:

```nix
imports = [ (builtins.getFlake "github:borttappat/tools?dir=nessus").nixosModules.default ];
nessus.enable = true;
```

See `nessus/README.md` for full usage.

---

## bloodhound-ce

BloodHound CE (SpecterOps' AD/Entra attack-path analysis tool), run via
Docker, same daemon-preflight/sudo-fallback pattern as `nessus`.

```bash
nix run "github:borttappat/tools?dir=bloodhound-ce"
```

Ctrl+C stops it cleanly with data preserved. Full reset:

```bash
nix run "github:borttappat/tools?dir=bloodhound-ce#bloodhound-wipe"
```

See `bloodhound-ce/README.md` for full usage.

---

## slides

A shell for giving terminal presentations with `slides`, themed from your
current pywal colors if you have any. It opens your shell with the tools
available and prints a short help text.

```bash
nix run "github:borttappat/tools?dir=slides"
```

Then run `present talk.md` inside the shell. See `slides/README.md` for full usage.

---

## cashe

Records every interactive terminal (bash, zsh, fish) with asciinema and writes
a plain-text transcript when it closes. `rec -r NAME` names the running session;
`rec -l`, `rec -p` and `rec -a` list and print sessions.

Try it in a clean shell, with recordings in a temporary directory:

```bash
nix run "github:borttappat/tools?dir=cashe"
```

```bash
nix run "github:borttappat/tools?dir=cashe" -- fish
```

Or as a NixOS module:

```nix
imports = [ inputs.cashe.nixosModules.default ];
programs.cashe.enable = true;
```

See `cashe/README.md` for full usage.

---

## devtunnel

Microsoft Dev Tunnels CLI, which nixpkgs does not package, plus `receive`:
an upload page on this machine, reachable from a Windows browser through a
temporary tunnel.

```bash
nix run "github:borttappat/tools?dir=devtunnel" -- --help
```

```bash
nix run "github:borttappat/tools?dir=devtunnel#receive"
```

See `devtunnel/README.md` for full usage.

---

## gitgot

BishopFox's GitGot, a semi-automated search of public GitHub code and gists
for secrets. The GitHub token (no scopes needed) lives in a local file, so it
is saved once and each run is one short command.

```bash
nix run "github:borttappat/tools?dir=gitgot" -- --set-token
```

```bash
nix run "github:borttappat/tools?dir=gitgot" -- -q example.com
```

See `gitgot/README.md` for full usage.

---

## roadrecon

dirkjanm's ROADrecon from ROADtools: enumerates an Entra ID (Azure AD)
tenant into a local database and explores it in a web GUI. Built against
marshmallow 3, since the nixpkgs package crashes on startup with
marshmallow 4.

```bash
nix run "github:borttappat/tools?dir=roadrecon" -- auth --device-code
```

```bash
nix run "github:borttappat/tools?dir=roadrecon" -- gather
```

```bash
nix run "github:borttappat/tools?dir=roadrecon" -- gui
```

See `roadrecon/README.md` for full usage.

---

## roadtx

dirkjanm's ROADtools Token eXchange: interactive Entra ID (Azure AD)
authentication in a real Firefox window, for MFA and Conditional Access
logins that roadrecon's own flows can't do. Firefox and geckodriver are
bundled, and the token it writes feeds straight into roadrecon.

```bash
nix run "github:borttappat/tools?dir=roadtx" -- interactiveauth
```

See `roadtx/README.md` for full usage.
