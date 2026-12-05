{
  description = "PQCARD host tools";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
        in
        {
          default = pkgs.callPackage ./host/package.nix { };
          pqcard = self.packages.${system}.default;
        });

      nixosModules.default = import ./nix/module.nix;
      nixosModules.pqcard-agent = self.nixosModules.default;

      apps = forAllSystems (system:
        let
          package = self.packages.${system}.default;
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
          pqcard-openpgp = {
            type = "app";
            program = "${package}/bin/pqcard-openpgp";
            meta.description = "PQCARD OpenPGP provisioning tool";
          };
        });
    };
}
