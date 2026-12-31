{
  config,
  lib,
  pkgs,
  ...
}:

let
  inherit (lib)
    mkEnableOption
    mkIf
    mkOption
    ;
  cfg = config.services.rugix;
  toml = pkgs.formats.toml { };
  json = pkgs.formats.json { };
  usesSystemRuntime = (cfg.ctrlSettings.compatibility.source or null) == "system-runtime";
  componentsDir = if usesSystemRuntime then "system-runtime/components" else "rugix/components";
  ctrlVersion = lib.removePrefix "v" (lib.getVersion cfg.package);
  # Rugix Ctrl runs `docker` by name for Compose apps.
  appRuntimePath = lib.optional cfg.apps.dockerCompose.enable config.virtualisation.docker.package;
in

{
  options.services.rugix = {
    enable = mkEnableOption "Rugix lifecycle management";

    package = lib.mkPackageOption pkgs "rugix-ctrl" { };

    settings = mkOption {
      inherit (toml) type;
      default = { };
      description = "Rugix Ctrl system configuration written to /etc/rugix/system.toml.";
    };

    ctrlSettings = mkOption {
      inherit (toml) type;
      default = { };
      description = ''
        Rugix Ctrl configuration written to /etc/rugix/ctrl.toml, such as the
        product and minimum versions that bundles must match. Without settings,
        the module writes no file.
      '';
    };

    apps.enable = mkEnableOption "Rugix Apps lifecycle and boot recovery";

    apps.dockerCompose.enable = mkEnableOption "Docker Compose Rugix Apps";

    daemon = {
      enable = mkEnableOption "the privileged Rugix Ctrl operation daemon, which requires a Rugix Ctrl newer than 1.5.1 for its `socket-group` setting";

      features = {
        factoryReset = mkEnableOption "factory-reset operations through the daemon";
        systemCommit = mkEnableOption "system-commit operations through the daemon";
        systemReboot = mkEnableOption "system-reboot operations through the daemon";
        appLifecycle = mkEnableOption "Rugix Apps operations through the daemon";
      };
    };
  };

  config = lib.mkMerge [
    (mkIf cfg.apps.dockerCompose.enable {
      services.rugix = {
        enable = true;
        apps.enable = true;
      };

      virtualisation.docker.enable = true;

      environment.etc."${componentsDir}/docker-compose.json".source =
        json.generate "docker-compose-component.json"
          {
            id = "runtime.docker-compose";
            version = pkgs.docker-compose.version;
          };
    })

    (mkIf (cfg.enable && usesSystemRuntime) {
      # Rugix Ctrl provides this component only for the other component source.
      environment.etc."system-runtime/components/rugix-host.json".source =
        json.generate "rugix-host-component.json"
          {
            id = "rugix.host";
            provides = [
              {
                id = "host.arch";
                value = pkgs.stdenv.hostPlatform.rust.platform.arch;
              }
            ]
            ++ lib.optional (ctrlVersion != "") (
              if builtins.match "[0-9]+([.][0-9]+)+([-+].*)?" ctrlVersion != null then
                {
                  id = "rugix.ctrl";
                  version = ctrlVersion;
                }
              else
                {
                  id = "rugix.ctrl";
                  value = ctrlVersion;
                }
            );
          };
    })

    (mkIf cfg.enable {
      environment.systemPackages = [ cfg.package ];
      environment.etc."rugix/system.toml".source = toml.generate "rugix-system.toml" cfg.settings;
      environment.etc."rugix/ctrl.toml" = mkIf (cfg.ctrlSettings != { }) {
        source = toml.generate "rugix-ctrl.toml" cfg.ctrlSettings;
      };

      users.groups = mkIf cfg.daemon.enable {
        rugix-daemon = { };
      };

      environment.etc."rugix/daemon.toml" = mkIf cfg.daemon.enable {
        source = toml.generate "rugix-daemon.toml" {
          # The daemon itself stays `root:root`, so that the files it creates do not
          # belong to its clients' group.
          socket-group = "rugix-daemon";
          features = {
            factory-reset = cfg.daemon.features.factoryReset;
            system-commit = cfg.daemon.features.systemCommit;
            system-reboot = cfg.daemon.features.systemReboot;
            app-lifecycle = cfg.daemon.features.appLifecycle;
          };
        };
      };

      systemd.services = {
        rugix-ctrl-daemon = mkIf cfg.daemon.enable {
          description = "Privileged Rugix Ctrl Operation Daemon";
          wantedBy = [ "multi-user.target" ];
          after = [ "local-fs.target" ];
          path = appRuntimePath;
          serviceConfig = {
            Type = "simple";
            User = "root";
            ExecStart = "${cfg.package}/bin/rugix-ctrl daemon";
            Restart = "on-failure";
          };
        };

        rugix-apps-restore-units = mkIf cfg.apps.enable {
          description = "Restore Rugix App Units into systemd";
          wantedBy = [ "multi-user.target" ];
          after = [ "local-fs.target" ];
          unitConfig.DefaultDependencies = false;
          path = appRuntimePath;
          serviceConfig = {
            Type = "oneshot";
            ExecStart = "${cfg.package}/bin/rugix-ctrl apps service-manager systemd restore-units";
            RemainAfterExit = true;
          };
        };

        rugix-apps-recover = mkIf cfg.apps.enable {
          description = "Recover Interrupted Rugix App Transitions";
          wantedBy = [ "multi-user.target" ];
          wants = [ "rugix-apps-restore-units.service" ];
          requires = lib.optional cfg.apps.dockerCompose.enable "docker.service";
          after = [
            "multi-user.target"
            "rugix-apps-restore-units.service"
          ]
          ++ lib.optional cfg.apps.dockerCompose.enable "docker.service";
          path = appRuntimePath;
          serviceConfig = {
            Type = "oneshot";
            ExecStart = "${cfg.package}/bin/rugix-ctrl apps recover";
            RemainAfterExit = true;
          };
        };
      };
    })
  ];
}
