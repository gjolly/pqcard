{ lib
, age
, esptool
, openssl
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
      ./systemd
    ];
  };

  build-system = [ python3.pkgs.hatchling ];
  dependencies = [ python3.pkgs.pyscard ];

  nativeBuildInputs = [ makeWrapper ];
  nativeCheckInputs = [ python3.pkgs.pytestCheckHook age esptool openssl ];

  preCheck = ''
    export PYTHONPATH="$PWD/src''${PYTHONPATH:+:$PYTHONPATH}"
  '';

  postInstall = ''
    for program in pqcard-agent pqcard; do
      wrapProgram $out/bin/$program \
        --prefix PATH : ${lib.makeBinPath [ pinentry-gnome3 age esptool openssl ]}
    done

    install -Dm644 ${./systemd/pqcard-agent.service.in} \
      $out/lib/systemd/user/pqcard-agent.service
    substituteInPlace $out/lib/systemd/user/pqcard-agent.service \
      --replace-fail @package@ $out
    install -Dm644 ${./systemd/pqcard.environment} \
      $out/etc/environment.d/50-pqcard.conf
  '';

  pythonImportsCheck = [ "pqcard.agent" "pqcard.bringup" "pqcard.keyfile" ];

  meta = {
    description = "OpenSSH agent and host tools for the PQCARD composite ML-DSA smart card";
    license = lib.licenses.agpl3Only;
    mainProgram = "pqcard-agent";
    platforms = lib.platforms.linux;
  };
}
