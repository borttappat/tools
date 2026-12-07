{
  description = "devtunnel - Microsoft Dev Tunnels CLI, plus a one-command upload inbox";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-26.05";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = {
    self,
    nixpkgs,
    flake-utils,
  }:
    flake-utils.lib.eachSystem ["x86_64-linux"] (system: let
      # devtunnel is unfree; allowed here so `nix run` needs no NIXPKGS_ALLOW_UNFREE.
      pkgs = import nixpkgs {
        inherit system;
        config.allowUnfreePredicate = p: nixpkgs.lib.getName p == "devtunnel";
      };
      inherit (pkgs) lib;

      # Microsoft publishes only an unversioned URL, so this hash breaks whenever a
      # new build ships. Bump both lines: `nix store prefetch-file <url>` prints the
      # hash, `devtunnel --version` the version.
      version = "1.3.56";
      src = pkgs.fetchurl {
        url = "https://tunnelsassetsprod.blob.core.windows.net/cli/linux-x64-devtunnel";
        hash = "sha256-cj1q69wiYGSu8yElj7F8iidwycwr0FAEwPuD5yswLD8=";
      };

      # A .NET single-file executable. The ELF itself only needs glibc and
      # libstdc++; ICU, OpenSSL, Kerberos and libsecret are dlopened at runtime,
      # so they go on LD_LIBRARY_PATH instead of RPATH.
      devtunnel = pkgs.stdenv.mkDerivation {
        pname = "devtunnel";
        inherit version src;
        dontUnpack = true;
        # Stripping would cut off the bundle appended to the ELF.
        dontStrip = true;
        nativeBuildInputs = [pkgs.autoPatchelfHook pkgs.makeWrapper];
        buildInputs = [pkgs.stdenv.cc.cc.lib];
        installPhase = ''
          install -Dm755 $src $out/libexec/devtunnel
          makeWrapper $out/libexec/devtunnel $out/bin/devtunnel \
            --prefix LD_LIBRARY_PATH : ${lib.makeLibraryPath (with pkgs; [icu openssl krb5 libsecret zlib])} \
            --run 'export DOTNET_BUNDLE_EXTRACT_BASE_DIR="''${DOTNET_BUNDLE_EXTRACT_BASE_DIR:-''${XDG_CACHE_HOME:-$HOME/.cache}/devtunnel}"'
        '';
        doInstallCheck = true;
        installCheckPhase = ''
          HOME=$TMPDIR $out/bin/devtunnel --version | grep -F ${version}
        '';
        meta = {
          description = "Microsoft Dev Tunnels CLI";
          homepage = "https://learn.microsoft.com/azure/developer/dev-tunnels/";
          license = lib.licenses.unfree;
          sourceProvenance = [lib.sourceTypes.binaryNativeCode];
          mainProgram = "devtunnel";
          platforms = ["x86_64-linux"];
        };
      };

      # Serves a fresh directory as a drag-and-drop upload page (dufs, bound to
      # localhost) and exposes it through a temporary dev tunnel.
      receive = pkgs.writeShellApplication {
        name = "devtunnel-receive";
        runtimeInputs = [devtunnel pkgs.dufs pkgs.coreutils pkgs.gnugrep];
        text = ''
          usage() {
            cat <<EOF
          Usage: devtunnel-receive [DIR] [-p PORT] [--anonymous]

          Serves DIR (default: ~/Downloads/devtunnel-inbox-<date>) as an upload page
          and exposes it through a temporary dev tunnel until Ctrl-C.

            -p, --port PORT  local port for the upload server (default 8080)
            --anonymous      anyone with the URL can upload; without it, visitors
                             sign in with the same account as this machine
          EOF
          }

          dir=""
          port=8080
          anonymous=()
          while [ $# -gt 0 ]; do
            case "$1" in
              -p | --port) port="$2"; shift 2 ;;
              --anonymous) anonymous=(--allow-anonymous); shift ;;
              -h | --help) usage; exit 0 ;;
              -*) usage >&2; exit 1 ;;
              *) dir="$1"; shift ;;
            esac
          done
          dir="''${dir:-$HOME/Downloads/devtunnel-inbox-$(date +%Y%m%d-%H%M)}"
          mkdir -p "$dir"

          if ! devtunnel user show 2>/dev/null | grep -qi "logged in as"; then
            echo "Not logged in to Dev Tunnels; starting a GitHub device-code login."
            devtunnel user login -g -d
          fi

          dufs --allow-upload -b 127.0.0.1 -p "$port" "$dir" >/dev/null &
          dufs_pid=$!
          trap 'kill "$dufs_pid" 2>/dev/null' EXIT

          echo "Receiving into: $dir"
          if [ ''${#anonymous[@]} -gt 0 ]; then
            echo "WARNING: anonymous access, anyone with the URL can upload until Ctrl-C."
          else
            echo "Open the https URL below and sign in with the same account."
          fi
          devtunnel host -p "$port" "''${anonymous[@]}"
        '';
      };
    in {
      packages = {
        default = devtunnel;
        inherit devtunnel receive;
      };

      apps = {
        default = flake-utils.lib.mkApp {drv = devtunnel;};
        receive = flake-utils.lib.mkApp {drv = receive;};
      };
    });
}
