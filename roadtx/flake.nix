{
  description = "roadtx - ROADtools Token eXchange, Selenium-driven Entra ID auth";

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

      # Neither roadtx nor its selenium-wire fork are in nixpkgs, so both are
      # built from PyPI wheels. roadlib matches the roadrecon flake.
      python = pkgs.python3.override {
        self = python;
        packageOverrides = pyfinal: pyprev: {
          roadlib = pyfinal.buildPythonPackage rec {
            pname = "roadlib";
            version = "1.7.0";
            format = "wheel";
            src = pyfinal.fetchPypi {
              inherit pname version format;
              dist = "py3";
              python = "py3";
              hash = "sha256-hRmhDKjEEkZxK/9gIHZwzNN9D9tXP2SZ+9LmGq0S46A=";
            };
            dependencies = with pyfinal; [requests cryptography sqlalchemy pyjwt cbor2 aiohttp];
            pythonImportsCheck = ["roadtools.roadlib"];
          };

          # dirkjanm's fork of selenium-wire; same deps as the nixpkgs package
          # plus ruamel-yaml and typing-extensions.
          selenium-wire-roadtx = pyprev.selenium-wire.overridePythonAttrs (old: rec {
            pname = "selenium-wire-roadtx";
            version = "5.2.4";
            format = "wheel";
            pyproject = null;
            src = pyfinal.fetchPypi {
              pname = "selenium_wire_roadtx";
              inherit version format;
              dist = "py3";
              python = "py3";
              hash = "sha256-hhuPGRFvo57gtF9JieMJfJpHcwhBe8YbOI5CM78gxwY=";
            };
            propagatedBuildInputs =
              (old.propagatedBuildInputs or [])
              ++ (with pyfinal; [ruamel-yaml typing-extensions]);
            doCheck = false;
            pythonImportsCheck = ["seleniumwire"];
            # nixpkgs marks selenium-wire broken (its source build); the fork's
            # prebuilt wheel installs fine, so the flag does not apply here.
            meta = (old.meta or {}) // {broken = false;};
          });

          roadtx = pyfinal.buildPythonPackage rec {
            pname = "roadtx";
            version = "1.22.1";
            format = "wheel";
            src = pyfinal.fetchPypi {
              inherit pname version format;
              dist = "py3";
              python = "py3";
              hash = "sha256-47CjZA8/7kFQ2oaR3w0ZOG+Ow5dd/ioX2S1JjUXx330=";
            };
            dependencies = with pyfinal; [
              roadlib
              requests
              selenium
              selenium-wire-roadtx
              pyotp
              pycryptodomex
              signxml
              setuptools
            ];
            pythonImportsCheck = ["roadtools.roadtx.selenium"];
            meta = {
              description = "ROADtools Token eXchange: interactive Entra ID authentication";
              homepage = "https://github.com/dirkjanm/ROADtools";
              license = lib.licenses.mit;
              mainProgram = "roadtx";
            };
          };
        };
      };

      roadtx-unwrapped = python.pkgs.toPythonApplication python.pkgs.roadtx;

      # roadtx drives Firefox through geckodriver; both must be on PATH. The
      # wrapper puts them there so no --driver-path or system install is needed.
      roadtx =
        pkgs.runCommand "roadtx-${roadtx-unwrapped.version}" {
          nativeBuildInputs = [pkgs.makeWrapper];
          inherit (roadtx-unwrapped) meta;
        } ''
          mkdir -p $out/bin
          makeWrapper ${roadtx-unwrapped}/bin/roadtx $out/bin/roadtx \
            --prefix PATH : ${lib.makeBinPath [pkgs.geckodriver pkgs.firefox]}
        '';
    in {
      packages = {
        default = roadtx;
        inherit roadtx roadtx-unwrapped;
      };

      apps.default = flake-utils.lib.mkApp {drv = roadtx;};
    });
}
