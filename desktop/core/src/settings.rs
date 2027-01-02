//! App preferences kept in a small JSON file. Launch at login lives in the OS, not here.
use crate::notify::Memory;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;

pub const UPDATE_CHECK_INTERVAL_SECS: u64 = 24 * 60 * 60;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    #[serde(default = "yes")]
    pub auto_update_check: bool,
    #[serde(default)]
    pub release_candidates: bool,
    /// Unix seconds of the last update check.
    #[serde(default)]
    pub last_checked: Option<u64>,
    /// The Admin server lanroamd last reported, kept for the install command shown while it is missing.
    #[serde(default)]
    pub admin_url: Option<String>,
    /// App version whose service upgrade already ran by itself, so a cancelled prompt is not repeated at every start.
    #[serde(default)]
    pub service_upgrade_tried: Option<String>,
    /// What was already notified, so a restart does not repeat it.
    #[serde(default)]
    pub notices: Memory,
}

fn yes() -> bool {
    true
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            auto_update_check: true,
            release_candidates: false,
            last_checked: None,
            admin_url: None,
            service_upgrade_tried: None,
            notices: Memory::default(),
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
        crate::files::replace(path, &serde_json::to_string_pretty(self).unwrap())
    }

    /// True when automatic update checks are enabled and none ran within the last 24 hours.
    pub fn update_check_due(&self, now_secs: u64) -> bool {
        self.auto_update_check
            && match self.last_checked {
                None => true,
                Some(last) => now_secs.saturating_sub(last) >= UPDATE_CHECK_INTERVAL_SECS,
            }
    }

    /// Time remaining from `now_secs` until the next automatic check is due, or `None` when disabled.
    pub fn next_update_check_delay(&self, now_secs: u64) -> Option<Duration> {
        if !self.auto_update_check {
            return None;
        }
        let remaining = match self.last_checked {
            None => 0,
            Some(last) => UPDATE_CHECK_INTERVAL_SECS.saturating_sub(now_secs.saturating_sub(last)),
        };
        Some(Duration::from_secs(remaining))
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
            release_candidates: true,
            last_checked: Some(7),
            admin_url: Some("https://admin.example.net".into()),
            service_upgrade_tried: Some("1.2.3".into()),
            notices: Memory::default(),
        };
        s.save(&path).unwrap();
        assert_eq!(Settings::load(&path), s);
        std::fs::write(&path, "{nope").unwrap();
        assert_eq!(Settings::load(&path), Settings::default());
        std::fs::write(&path, "{}").unwrap();
        assert!(Settings::load(&path).auto_update_check);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_save_replaces_the_file_whole_and_keeps_it_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("lrs{}", crate::pkce::random_token(6).replace(['-', '_'], "x")));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let earlier = dir.join("earlier");
        std::fs::hard_link(&path, &earlier).unwrap();

        Settings::default().save(&path).unwrap();

        assert_eq!(
            std::fs::read_to_string(&earlier).unwrap(),
            "old",
            "the old file was written over in place"
        );
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2, "a temporary file was left");

        let blocked = dir.join("blocked");
        std::fs::create_dir_all(blocked.join("full")).unwrap();
        assert!(Settings::default().save(&blocked).is_err());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 3, "a failed save left a temporary file");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn daily_update_check_respects_toggle_and_24h_interval() {
        let day = UPDATE_CHECK_INTERVAL_SECS;
        assert_eq!(day, 86_400);

        let never = Settings::default();
        assert!(never.update_check_due(1_000));
        assert_eq!(never.next_update_check_delay(1_000), Some(std::time::Duration::ZERO));

        let disabled = Settings {
            auto_update_check: false,
            release_candidates: true,
            last_checked: None,
            ..Default::default()
        };
        assert!(!disabled.update_check_due(1_000));
        assert_eq!(disabled.next_update_check_delay(1_000), None);

        let recent = Settings {
            auto_update_check: true,
            last_checked: Some(10_000),
            ..Default::default()
        };
        assert!(!recent.update_check_due(10_000 + day - 1));
        assert_eq!(
            recent.next_update_check_delay(10_000 + day - 1),
            Some(std::time::Duration::from_secs(1))
        );
        assert!(recent.update_check_due(10_000 + day));
        assert_eq!(recent.next_update_check_delay(10_000 + day), Some(std::time::Duration::ZERO));

        let earlier_clock = 9_000;
        assert!(!recent.update_check_due(earlier_clock));
        assert_eq!(
            recent.next_update_check_delay(earlier_clock),
            Some(std::time::Duration::from_secs(day))
        );
    }
}
