{
  pkgs ? import <nixpkgs> { },
}:
(pkgs.buildFHSEnv {
  name = "openpgp-s2-shell";
  targetPkgs =
    p: with p; [
      git
      curl
      wget
      cacert
      cmake
      ninja
      gnumake
      pkg-config
      flex
      bison
      gperf
      xz
      unzip
      zlib
      libusb1
      stdenv.cc.cc
      openssl
      jdk21_headless
      pcsclite
      ccid
      pinentry-gnome3
      ruff
      mypy
      clang-tools
      cbmc
      openssh
      (lib.getLib udev)
      (python312.withPackages (ps: [ ps.pyscard ps.pytest ]))
    ];
  runScript = "bash";
}).env
