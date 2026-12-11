//! System configuration.

use std::fs;
use std::path::Path;

use reportify::ResultExt;
use reportify::bail;

use crate::error::CtrlResult;
use crate::schema::system::PartitionConfig;
use crate::schema::system::SystemConfig;

/// Path of the system configuration file.
pub const SYSTEM_CONFIG_PATH: &str = "/etc/rugix/system.toml";

/// Load and validate the system configuration.
pub fn load_system_config() -> CtrlResult<SystemConfig> {
    let config = if Path::new(SYSTEM_CONFIG_PATH).exists() {
        toml::from_str::<SystemConfig>(
            &fs::read_to_string(SYSTEM_CONFIG_PATH)
                .whatever("unable to read system configuration file")?,
        )
        .whatever("unable to parse system configuration file")?
    } else {
        SystemConfig::default()
    };
    validate(&config)?;
    Ok(config)
}

/// Cross-field consistency checks that JSON Schema cannot express.
fn validate(config: &SystemConfig) -> CtrlResult<()> {
    if let Some(partition) = &config.config_partition
        && partition.driver.is_some()
    {
        bail!(
            "config-partition.driver is not supported: drivers are only valid \
                 on the data partition"
        );
    }
    if let Some(partition) = &config.data_partition {
        validate_data_partition(partition)?;
    }
    Ok(())
}

fn validate_data_partition(partition: &PartitionConfig) -> CtrlResult<()> {
    if partition.driver.is_some() && partition.mount_script.is_some() {
        bail!(
            "data-partition: `driver` and `mount-script` are mutually exclusive — \
             pick one (use `driver = {{ type = \"custom\", mount-script = \"...\" }}` \
             when migrating an existing `mount-script`)"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use indoc::indoc;

    use crate::schema::system::BootFlowConfig;
    use crate::schema::system::SlotConfig;

    use super::SystemConfig;
    use super::validate;

    /// An A/B configuration decodes the U-Boot flow, slot devices, and group aliases.
    #[test]
    fn parses_ab_uboot_configuration() {
        let config = toml::from_str::<SystemConfig>(indoc! {r#"
            [config-partition]
            disabled = false
            device = "/dev/sda1"

            [data-partition]
            disabled = false
            partition = 7

            [boot-flow]
            type = "rpi-uboot"

            [slots.boot-a]
            type = "block"
            partition = 2

            [slots.boot-b]
            type = "block"
            device = "/dev/sda3"

            [slots.system-a]
            type = "block"
            device = "/dev/sda4"

            [slots.system-b]
            type = "block"
            device = "/dev/sda5"

            [slots.app-config]
            type = "block"
            device = "/dev/sda6"
            protected = true

            [boot-groups.a]
            slots = { boot = "boot-a", system = "system-a" }

            [boot-groups.b]
            slots = { boot = "boot-b", system = "system-b" }
        "#})
        .unwrap();
        assert!(matches!(
            config.boot_flow,
            Some(BootFlowConfig::RpiUboot(_))
        ));
        let slots = config.slots.unwrap();
        let groups = config.boot_groups.unwrap();
        for (group, boot, system) in [("a", "boot-a", "system-a"), ("b", "boot-b", "system-b")] {
            assert_eq!(groups[group].slots["boot"].as_str(), boot);
            assert_eq!(groups[group].slots["system"].as_str(), system);
            assert!(matches!(slots[system], SlotConfig::Block(_)));
        }
        let SlotConfig::Block(boot_a) = &slots["boot-a"] else {
            panic!("expected boot-a to be a block slot");
        };
        let SlotConfig::Block(boot_b) = &slots["boot-b"] else {
            panic!("expected boot-b to be a block slot");
        };
        assert_eq!(boot_a.partition, Some(2));
        assert_eq!(boot_b.device.as_deref(), Some("/dev/sda3"));
    }

    /// The data mount failure policy is opt-in through the kebab-case TOML field.
    #[test]
    fn data_mount_failure_policy_uses_kebab_case_and_defaults_to_false() {
        let config = toml::from_str::<SystemConfig>(indoc! {r#"
            [data-partition]
            fail-on-mount-error = true
        "#})
        .unwrap();
        assert_eq!(
            config.data_partition.unwrap().fail_on_mount_error,
            Some(true)
        );

        let default = toml::from_str::<SystemConfig>("[data-partition]").unwrap();
        assert!(
            !default
                .data_partition
                .unwrap()
                .fail_on_mount_error
                .unwrap_or(false)
        );
    }

    /// A data partition may use a driver or a legacy mount script exclusively.
    #[test]
    fn test_driver_and_mount_script_are_mutually_exclusive() {
        let config: SystemConfig = toml::from_str(indoc! {r#"
            [data-partition]
            mount-script = "/usr/lib/example/mount"

            [data-partition.driver]
            type = "plaintext-ext4"
        "#})
        .unwrap();
        let err = validate(&config).expect_err("validation should reject the conflict");
        let rendered = format!("{err:?}");
        assert!(
            rendered.contains("mutually exclusive"),
            "expected mutual-exclusion error, got: {rendered}"
        );
    }

    /// Storage drivers are supported only on the data partition.
    #[test]
    fn test_driver_rejected_on_config_partition() {
        let config: SystemConfig = toml::from_str(indoc! {r#"
            [config-partition.driver]
            type = "plaintext-ext4"
        "#})
        .unwrap();
        let err = validate(&config).expect_err("validation should reject config-partition driver");
        let rendered = format!("{err:?}");
        assert!(
            rendered.contains("config-partition"),
            "expected config-partition error, got: {rendered}"
        );
    }

    /// Serializing and parsing passphrase-backed LUKS2 configuration preserves its
    /// settings.
    #[test]
    fn test_luks2_passphrase_round_trips() {
        let config: SystemConfig = toml::from_str(indoc! {r#"
            [data-partition.driver]
            type = "luks2-passphrase"
            passphrase-file = "/run/rugix/mounts/config/.rugix/data.key"
            label = "data"
        "#})
        .unwrap();
        validate(&config).unwrap();
        // Round-trip through serialization to make sure `kebab-case` survives.
        let serialised = toml::to_string(&config).unwrap();
        assert!(serialised.contains("type = \"luks2-passphrase\""));
        assert!(serialised.contains("passphrase-file"));
    }
}
