# roadtx

[ROADtools Token eXchange](https://github.com/dirkjanm/ROADtools) (dirkjanm)
for Nix: interactive Entra ID (Azure AD) authentication driven through a real
Firefox window with Selenium. It handles logins that non-interactive flows
can't, MFA and Conditional Access, and can feed the resulting token to
[roadrecon](../roadrecon).

## Why not nixpkgs

Neither roadtx nor its Selenium fork (`selenium-wire-roadtx`) are in nixpkgs,
so this flake builds both from PyPI wheels:

- roadtx 1.22.1
- selenium-wire-roadtx 5.2.4, built by overriding the nixpkgs
  `selenium-wire` derivation with the fork's wheel (and clearing its `broken`
  flag, which applied to the old source build, not this wheel)
- roadlib 1.7.0, same as the roadrecon flake

The `roadtx` command is wrapped so `geckodriver` and `firefox` from nixpkgs
are on its PATH. You don't need `--driver-path` or a system Firefox, and a
browser window opens straight away.

## Usage

Interactive login. A Firefox window opens; sign in and complete MFA there. On
success it writes `.roadtools_auth` in the current directory.

```bash
nix run "github:borttappat/tools?dir=roadtx" -- interactiveauth
```

Hand the token to roadrecon from the same folder:

```bash
nix run "github:borttappat/tools?dir=roadrecon" \
  -- gather --tokenfile .roadtools_auth
```

Other entry points:

- `interactiveauth -u USER -p PASS --otpseed SEED`: autofills username,
  password and a TOTP code, so only the interactive steps are left manual.
- `keepassauth`: pulls credentials from a KeePass database instead.
- `browserprtauth` / `browserprtinject`: emulate Edge with a Primary Refresh
  Token, for device-backed sessions.
- `prtenrich`: add an MFA claim to a PRT.
- `--headless`: run Firefox without a visible window (not for the manual
  flows, which need the window).
- `graphrequest`: send a request to Microsoft Graph with an acquired token.

Every subcommand has its own `-h`.

## Relation to roadrecon

`roadrecon auth` only does non-interactive flows (device code, username and
password, refresh token, PRT). Use roadtx when you need a browser login, then
point roadrecon at the `.roadtools_auth` it produces. For most MFA accounts
`roadrecon auth --device-code` is enough and roadtx isn't needed.

## Updating

Versions and wheel hashes are pinned in `flake.nix`. To move a package, change
its `version` and take the wheel's sha256 from PyPI
(`https://pypi.org/pypi/<name>/<version>/json`) as an SRI `sha256-...` hash.
