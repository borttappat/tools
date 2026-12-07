{
  description = "gitgot - BishopFox GitGot, with the GitHub token read from a local file";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-26.05";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = {
    self,
    nixpkgs,
    flake-utils,
  }:
    flake-utils.lib.eachSystem ["x86_64-linux" "aarch64-linux"] (system: let
      pkgs = nixpkgs.legacyPackages.${system};
      inherit (pkgs) lib;

      # Upstream has no releases; pin a commit.
      src = pkgs.fetchFromGitHub {
        owner = "BishopFox";
        repo = "GitGot";
        rev = "4ce0d88a36c285a7ceaca84104009a8e3b6f6e99";
        hash = "sha256-J8Au7Kdm7zL173CHnLwlsA/R0BaNbSe5XpidmyYF/DQ=";
      };

      python = pkgs.python3.withPackages (ps: with ps; [pygithub beautifulsoup4 requests ssdeep]);

      # gitgot.py finds checks/default.list next to itself, so both are kept together.
      gitgot-unwrapped = pkgs.stdenvNoCC.mkDerivation {
        pname = "gitgot-unwrapped";
        version = "unstable-2024-03-07";
        inherit src;
        dontBuild = true;
        installPhase = ''
          mkdir -p $out/share/gitgot
          cp -r gitgot.py checks $out/share/gitgot/
        '';
      };

      gitgot = pkgs.writeShellApplication {
        name = "gitgot";
        runtimeInputs = [pkgs.coreutils];
        text = ''
          token_file="''${GITGOT_TOKEN_FILE:-''${XDG_CONFIG_HOME:-$HOME/.config}/gitgot/token}"

          if [ "''${1:-}" = "--set-token" ]; then
            mkdir -p "$(dirname "$token_file")"
            if [ -t 0 ]; then
              printf 'GitHub token (no scopes needed): ' >&2
              IFS= read -rs token
              echo >&2
            else
              IFS= read -r token
            fi
            [ -n "$token" ] || { echo "Empty token, nothing saved." >&2; exit 1; }
            (umask 077; printf '%s\n' "$token" > "$token_file")
            echo "Saved to $token_file" >&2
            exit 0
          fi

          if [ -z "''${GITHUB_ACCESS_TOKEN:-}" ]; then
            if [ ! -r "$token_file" ]; then
              echo "No GitHub token. Run 'gitgot --set-token' or set GITHUB_ACCESS_TOKEN." >&2
              exit 1
            fi
            GITHUB_ACCESS_TOKEN="$(tr -d '[:space:]' < "$token_file")"
            export GITHUB_ACCESS_TOKEN
          fi

          exec ${python}/bin/python3 ${gitgot-unwrapped}/share/gitgot/gitgot.py "$@"
        '';
        meta = {
          description = "Semi-automated search of public GitHub code for secrets";
          homepage = "https://github.com/BishopFox/GitGot";
          license = lib.licenses.lgpl3Plus;
          mainProgram = "gitgot";
        };
      };
    in {
      packages = {
        default = gitgot;
        inherit gitgot gitgot-unwrapped;
      };

      apps.default = flake-utils.lib.mkApp {drv = gitgot;};
    });
}
