# devtunnel

Microsoft Dev Tunnels CLI (`devtunnel`) for Nix, which nixpkgs does not
package, plus `receive`: one command that turns a Nix machine into an upload
inbox a Windows machine can reach with only a browser.

## The CLI

```bash
nix run "github:borttappat/tools?dir=devtunnel" -- --help
```

```bash
nix run "github:borttappat/tools?dir=devtunnel" -- user login -g -d
```

`-g -d` logs in with GitHub using a device code, which works on a headless
machine. `-e` uses a Microsoft account instead.

## Receive files from Windows

On the Nix machine:

```bash
nix run "github:borttappat/tools?dir=devtunnel#receive"
```

It logs in first if needed, creates `~/Downloads/devtunnel-inbox-<date>`,
serves it as an upload page on `127.0.0.1:8080` (dufs) and prints a
`https://<id>-8080.<region>.devtunnels.ms` URL. On Windows, open the URL,
sign in with the same account, and drag files onto the page. Ctrl-C stops the
server and deletes the temporary tunnel.

Options:

```
devtunnel-receive [DIR] [-p PORT] [--anonymous]
```

- `DIR`: where uploads land (created if missing).
- `-p PORT`: local port, default 8080.
- `--anonymous`: no sign-in on the Windows side. Anyone who has the URL can
  upload (and list the directory) until you press Ctrl-C, so use it only for
  short transfers.

From a Windows terminal, `curl.exe -T file.zip <url>/file.zip` also works with
`--anonymous`. Uploads never overwrite or delete existing files.

## Updating

Microsoft serves only an unversioned download URL, so the pinned hash breaks
when a new build ships (the fetch fails with a hash mismatch). Get the new hash:

```bash
nix store prefetch-file \
  https://tunnelsassetsprod.blob.core.windows.net/cli/linux-x64-devtunnel
```

Then update `version` and `hash` in `flake.nix` (`devtunnel --version` prints
the version).
