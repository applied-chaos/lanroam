//! App preferences kept in a small JSON file. Launch at login lives in the OS, not here.
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    #[serde(default = "yes")]
    pub auto_update_check: bool,
    /// Unix seconds of the last update check.
    #[serde(default)]
    pub last_checked: Option<u64>,
    /// The Admin server lanroamd last reported, kept for the install command shown while it is missing.
    #[serde(default)]
    pub admin_url: Option<String>,
    /// App version whose service upgrade already ran by itself, so a cancelled prompt is not repeated at every start.
    #[serde(default)]
    pub service_upgrade_tried: Option<String>,
}

fn yes() -> bool {
    true
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            auto_update_check: true,
            last_checked: None,
            admin_url: None,
            service_upgrade_tried: None,
        }
    }
}

impl Settings {
    /// A missing or unreadable file gives the defaults.
    pub fn load(path: &Path) -> Settings {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, serde_json::to_string_pretty(self).unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_or_corrupt_files_give_defaults_and_saves_round_trip() {
        let dir = std::env::temp_dir().join(format!("lrs{}", crate::pkce::random_token(6).replace(['-', '_'], "x")));
        let path = dir.join("sub/settings.json");
        assert_eq!(Settings::load(&path), Settings::default());
        assert!(Settings::default().auto_update_check);
        let s = Settings {
            auto_update_check: false,
            last_checked: Some(7),
            admin_url: Some("https://admin.lanroam.dev".into()),
            service_upgrade_tried: Some("1.2.3".into()),
        };
        s.save(&path).unwrap();
        assert_eq!(Settings::load(&path), s);
        std::fs::write(&path, "{nope").unwrap();
        assert_eq!(Settings::load(&path), Settings::default());
        std::fs::write(&path, "{}").unwrap();
        assert!(Settings::load(&path).auto_update_check);
        let _ = std::fs::remove_dir_all(dir);
    }
}
