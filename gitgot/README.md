# gitgot

[GitGot](https://github.com/BishopFox/GitGot) (BishopFox) for Nix: a
semi-automated, feedback-driven search of public GitHub code and gists for
secrets. The wrapper reads the GitHub token from a local file, so a run is
one short command.

## Token

GitHub's code search needs a token. Create a classic token with **no scopes**
at <https://github.com/settings/tokens>, then save it once:

```bash
nix run "github:borttappat/tools?dir=gitgot" -- --set-token
```

It prompts without echoing and writes `~/.config/gitgot/token` (mode 600).
Piping works too: `echo "$TOKEN" | gitgot --set-token`.

Lookup order on each run:

1. `GITHUB_ACCESS_TOKEN`, if set
2. `$GITGOT_TOKEN_FILE`, default `${XDG_CONFIG_HOME:-~/.config}/gitgot/token`

`GITGOT_TOKEN_FILE` lets you keep a separate token per engagement.

## Usage

```bash
nix run "github:borttappat/tools?dir=gitgot" -- -q example.com
```

All other arguments go straight to GitGot:

```
gitgot -q QUERY [-f CHECKS] [-o LOG] [-r STATE]
              [--gist] [--line-numbers] [-u URL]
```

- `-q`: GitHub code search query. Quote it (`-q '"example.com"'`) for an
  exact match instead of GitHub's tokenized search.
- `-f`: regex checks file, default GitGot's `checks/default.list`.
- `-o`: log file, default `logs/<query>.log`.
- `-r`: resume from a saved state file in `states/`.
- `--gist`: search gists instead of code.
- `-u`: self-hosted GitHub Enterprise URL.

During a run GitGot asks for feedback on each hit and can ignore results by
file name, repository, user or fuzzy content match. It writes `logs/` and
`states/` into the current directory, so run it from an engagement folder.

## Updating

Upstream has no releases; `flake.nix` pins a commit. To move it, change
`rev` and set `hash` from:

```bash
nix flake prefetch --json \
  github:BishopFox/GitGot/<rev>
```
