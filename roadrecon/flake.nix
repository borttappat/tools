{
  description = "roadrecon - ROADtools Entra ID recon, built against marshmallow 3";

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

      # nixpkgs builds roadrecon against marshmallow 4, which dropped
      # `class Meta: fields = (...)`; roadrecon dies on import with
      # KeyError: 'objectId'. Upstream pins marshmallow<4, so this scope does too.
      python = pkgs.python3.override {
        self = python;
        packageOverrides = pyfinal: pyprev: {
          marshmallow = pyprev.marshmallow.overridePythonAttrs (old: rec {
            version = "3.26.1";
            format = "wheel";
            pyproject = null;
            src = pyprev.fetchPypi {
              pname = "marshmallow";
              inherit version format;
              dist = "py3";
              python = "py3";
              hash = "sha256-M1BAnyCnCn5OEaJ2YRh7d83K6yCrykHBRU/jNja+oJw=";
            };
            doCheck = false;
          });
          marshmallow-sqlalchemy = pyprev.marshmallow-sqlalchemy.overridePythonAttrs {doCheck = false;};
          # 1.5.0 requires marshmallow>=4; 1.4.0 is the last to accept 3.x.
          flask-marshmallow = pyprev.flask-marshmallow.overridePythonAttrs (old: rec {
            version = "1.4.0";
            format = "wheel";
            pyproject = null;
            src = pyprev.fetchPypi {
              pname = "flask_marshmallow";
              inherit version format;
              dist = "py3";
              python = "py3";
              hash = "sha256-t1j8LEKNDL7m/QzPDVVST+nkJqhqF33MD8jNca1LfFk=";
            };
            doCheck = false;
          });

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

          roadrecon = pyfinal.buildPythonPackage rec {
            pname = "roadrecon";
            version = "2.0.0";
            format = "wheel";
            src = pyfinal.fetchPypi {
              inherit pname version format;
              dist = "py3";
              python = "py3";
              hash = "sha256-u2JIL38UhcIU82p5O96Q8D/XpHXJJOCqF0oCMhm/JpI=";
            };
            dependencies = with pyfinal; [
              roadlib
              flask
              sqlalchemy
              marshmallow
              flask-sqlalchemy
              flask-marshmallow
              flask-cors
              marshmallow-sqlalchemy
              aiohttp
              openpyxl
            ];
            # Upstream pins flask<3 out of caution; flask 3 works for the GUI.
            pythonRelaxDeps = ["flask"];
            pythonImportsCheck = ["roadtools.roadrecon.server"];
            meta = {
              description = "Azure AD / Entra ID exploration framework (ROADtools)";
              homepage = "https://github.com/dirkjanm/ROADtools";
              license = lib.licenses.mit;
              mainProgram = "roadrecon";
            };
          };
        };
      };

      roadrecon = python.pkgs.toPythonApplication python.pkgs.roadrecon;
    in {
      packages = {
        default = roadrecon;
        inherit roadrecon;
      };

      apps.default = flake-utils.lib.mkApp {drv = roadrecon;};
    });
}
