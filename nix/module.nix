{ config, lib, pkgs, ... }:

let
  cfg = config.services.pqcard-agent;
  execArgs = [ "${cfg.package}/bin/pqcard-agent" ]
    ++ lib.optionals (cfg.reader != null) [ "--reader" cfg.reader ]
    ++ [ "--pin-timeout" (toString cfg.pinTimeout) ];
in
{
  options.services.pqcard-agent = {
    enable = lib.mkEnableOption "the PQCARD OpenSSH agent";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ../host/package.nix { };
      description = "The pqcard package providing pqcard and pqcard-agent.";
    };

    reader = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "Pol Henarejos Pico OpenPGP [HID Interface]";
      description = "Exact PC/SC reader name; autodetect when null.";
    };

    pinTimeout = lib.mkOption {
      type = lib.types.int;
      default = 300;
      description = "PIN cache lifetime in seconds.";
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ cfg.package ];
    environment.etc."environment.d/50-pqcard.conf".source =
      "${cfg.package}/etc/environment.d/50-pqcard.conf";

    systemd.user.services.pqcard-agent = {
      description = "PQCARD OpenSSH agent";
      documentation = [ "https://github.com/gjolly/esp32s2-security-module" ];
      wantedBy = [ "default.target" ];
      after = [ "default.target" ];
      serviceConfig = {
        Type = "simple";
        ExecStart = lib.concatMapStringsSep " " lib.escapeShellArg execArgs;
        Restart = "on-failure";
        RestartSec = 2;
      };
    };
  };
}
