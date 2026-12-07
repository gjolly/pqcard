{
  description = "PQCARD host tools and firmware checks";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;

      toolsFor = pkgs:
        let
          pythonEnv = pkgs.python312.withPackages (ps: [ ps.pyscard ps.pytest ]);
          dynamicLibraries = with pkgs; [
            libusb1
            zlib
            openssl
            pcsclite
            udev
          ];
        in
        {
          inherit pythonEnv;
          libraryPath = pkgs.lib.makeLibraryPath dynamicLibraries;
          packages = with pkgs; [
            age
            bash
            cacert
            ccid
            clang-tools
            cmake
            cbmc
            curl
            esptool
            findutils
            flex
            bison
            gcc
            gnumake
            gnugrep
            gnused
            gperf
            git
            jdk21_headless
            libusb1
            mypy
            ninja
            openssh
            openssl
            pcsclite
            pkg-config
            pinentry-gnome3
            procps
            pythonEnv
            ruff
            unzip
            wget
            which
            xz
            zlib
            udev
          ];
        };
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
        in
        {
          default = pkgs.callPackage ./host/package.nix { };
          pqcard = self.packages.${system}.default;
          # CodeQL is unfree. Keep it out of the default dev shell, but expose
          # it explicitly for `nix shell .#codeql` and the local CodeQL target.
          codeql = (import nixpkgs {
            inherit system;
            config.allowUnfree = true;
          }).codeql;
        });

      devShells = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
          tools = toolsFor(pkgs);
          qemuVm = import ./nix/qemu-vm.nix {
            inherit pkgs;
            pqcardPkg = self.packages.${system}.default;
          };
          codeql = (import nixpkgs {
            inherit system;
            config.allowUnfree = true;
          }).codeql;
          shellHook = ''
            export PATH="${tools.pythonEnv}/bin:$PATH"
            export IDF_TOOLS_PATH="$PWD/.idf-tools"
            export LD_LIBRARY_PATH="${tools.libraryPath}''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
            export PYTHONPATH="$PWD/host/src''${PYTHONPATH:+:$PYTHONPATH}"
            echo "PQCARD dev shell: nix run .#check  (or ./tools/check.sh)"
          '';
        in
        {
          default = pkgs.mkShell {
            packages = tools.packages;
            inherit shellHook;
          };
          codeql = pkgs.mkShell {
            packages = tools.packages ++ [ codeql ];
            shellHook = ''
              ${shellHook}
              echo "CodeQL shell: python3 tools/codeql_check.py"
            '';
          };
          qemu-ci = pkgs.mkShell {
            packages = tools.packages ++ qemuVm.qemuBuildDeps ++ qemuVm.vmTools;
            shellHook = ''
              ${shellHook}
              export VM_KERNEL="${qemuVm.vmKernel}"
              export VM_INITRD="${qemuVm.vmInitrd}"
              export VM_QEMU_X86="${qemuVm.vmQemuX86}"
              export VM_PATH_EXTRA="${qemuVm.vmPathExtra}"
              export VM_CCID_DRIVERS="${qemuVm.vmCcidDrivers}"
              echo "PQCARD QEMU CI shell: bash tools/qemu_ci.sh"
            '';
          };
        });

      apps = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
          package = self.packages.${system}.default;
          tools = toolsFor pkgs;
          qemuVm = import ./nix/qemu-vm.nix {
            inherit pkgs;
            pqcardPkg = package;
          };
          check = pkgs.writeShellApplication {
            name = "pqcard-check";
            runtimeInputs = tools.packages;
            text = ''
              export PATH="${tools.pythonEnv}/bin:$PATH"
              export LD_LIBRARY_PATH="${tools.libraryPath}''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
              exec bash ${./tools/check.sh} "$@"
            '';
          };
          qemuCi = pkgs.writeShellApplication {
            name = "pqcard-qemu-ci";
            runtimeInputs = tools.packages ++ qemuVm.qemuBuildDeps ++ qemuVm.vmTools;
            text = ''
              export PATH="${tools.pythonEnv}/bin:$PATH"
              export LD_LIBRARY_PATH="${tools.libraryPath}:${qemuVm.qemuLibraryPath}''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
              export PKG_CONFIG_PATH="${qemuVm.qemuPkgConfigPath}''${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
              export CPATH="${qemuVm.qemuIncludePath}''${CPATH:+:$CPATH}"
              export LIBRARY_PATH="${qemuVm.qemuLibraryPath}''${LIBRARY_PATH:+:$LIBRARY_PATH}"
              export VM_KERNEL="${qemuVm.vmKernel}"
              export VM_INITRD="${qemuVm.vmInitrd}"
              export VM_QEMU_X86="${qemuVm.vmQemuX86}"
              export VM_PATH_EXTRA="${qemuVm.vmPathExtra}"
              export VM_CCID_DRIVERS="${qemuVm.vmCcidDrivers}"
              exec bash ${./tools/qemu_ci.sh} "$@"
            '';
          };
        in
        {
          default = {
            type = "app";
            program = "${package}/bin/pqcard-agent";
            meta.description = "PQCARD OpenSSH agent";
          };
          pqcard = {
            type = "app";
            program = "${package}/bin/pqcard";
            meta.description = "PQCARD management CLI";
          };
          check = {
            type = "app";
            program = "${check}/bin/pqcard-check";
            meta.description = "Run the PQCARD host and firmware static-analysis suite";
          };
          qemu-ci = {
            type = "app";
            program = "${qemuCi}/bin/pqcard-qemu-ci";
            meta.description = "Run PQCARD QEMU ESP32-S2 integration tests against the pinned emulator";
          };
        });

      nixosModules.default = import ./nix/module.nix;
      nixosModules.pqcard-agent = self.nixosModules.default;
    };
}
