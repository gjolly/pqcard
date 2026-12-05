{ lib
, python3
, makeWrapper
, pinentry-gnome3
}:

python3.pkgs.buildPythonApplication {
  pname = "pqcard";
  version = (lib.importTOML ./pyproject.toml).project.version;
  pyproject = true;

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./pyproject.toml
      ./README.md
      ./src
      ./tests
    ];
  };

  build-system = [ python3.pkgs.hatchling ];
  dependencies = [ python3.pkgs.pyscard ];

  nativeBuildInputs = [ makeWrapper ];
  nativeCheckInputs = [ python3.pkgs.pytestCheckHook ];

  preCheck = ''
    export PYTHONPATH="$PWD/src''${PYTHONPATH:+:$PYTHONPATH}"
  '';

  postInstall = ''
    wrapProgram $out/bin/pqcard-agent \
      --prefix PATH : ${lib.makeBinPath [ pinentry-gnome3 ]}
  '';

  pythonImportsCheck = [ "pqcard.agent" ];

  meta = {
    description = "OpenSSH agent and host tools for the PQCARD composite ML-DSA smart card";
    mainProgram = "pqcard-agent";
    platforms = lib.platforms.linux;
  };
}
