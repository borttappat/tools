# roadrecon

[ROADrecon](https://github.com/dirkjanm/ROADtools) (dirkjanm) for Nix:
enumerates an Entra ID (Azure AD) tenant into a local SQLite database, then
explores it in a web GUI or exports it through plugins.

## Why not nixpkgs

`python3Packages.roadrecon` in nixpkgs is built against marshmallow 4, which
removed the `class Meta: fields = (...)` style roadrecon relies on. It dies on
startup with `KeyError: 'objectId'`. Upstream requires `marshmallow<4`, so this
flake builds roadrecon 2.0.0 in a Python scope with:

- marshmallow pinned to 3.26.1
- flask-marshmallow pinned to 1.4.0 (1.5.0 requires marshmallow 4)
- roadlib 1.7.0 (roadrecon 2.0.0 needs `>=1.7`)

Upstream also pins `flask<3`; that pin is relaxed and nixpkgs' flask 3 is used.

## Usage

Authenticate, gather, explore. Run it from an engagement folder: `auth`
writes `.roadtools_auth` and `gather` writes `roadrecon.db` into the current
directory.

```bash
nix run "github:borttappat/tools?dir=roadrecon" -- auth --device-code
```

```bash
nix run "github:borttappat/tools?dir=roadrecon" -- gather
```

```bash
nix run "github:borttappat/tools?dir=roadrecon" -- gui
```

The GUI listens on <http://127.0.0.1:5000> (`--host`, `--port` to change).

Other useful entry points:

- `auth -u USER -p PASS`: username and password (prompts if `-p` is empty).
- `auth --refresh-token file`: reuse the refresh token in `.roadtools_auth`.
- `gather --mfa`: include MFA details (needs a privileged account).
- `gatherall`: gather from all available APIs, including PIM and Azure RM.
- `plugin -h`: list exporters (`bloodhound`, `xlsexport`, `policies`, ...).

Every subcommand has its own `-h`.

## Updating

Versions and wheel hashes are pinned in `flake.nix`. To move a package, change
its `version` and take the wheel's sha256 from PyPI
(`https://pypi.org/pypi/<name>/<version>/json`), base64-encoded as an SRI
`sha256-...` hash. If upstream drops the `marshmallow<4` pin, the overrides
can go and the scope can follow nixpkgs.
