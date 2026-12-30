//! Safe sweeping of stale temporary browser profile directories.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

/// Ensures the background temp-dir stale profile sweep runs at most once per process.
static STALE_PROFILE_SWEEP_STARTED: AtomicBool = AtomicBool::new(false);

/// Default age threshold before an unlocked temp profile without a `SingletonLock`
/// is considered stale (prevents racing a concurrently starting browser).
const DEFAULT_STALE_PROFILE_AGE: Duration = Duration::from_secs(3_600);

/// Directory name prefixes created by `seleniumbase-rs` or Chromium for temp profiles.
const STALE_PROFILE_PREFIXES: &[&str] = &[
    "sb-cdp-",
    "sbrs-",
    "seleniumbase-rs-",
    ".org.chromium.Chromium.",
    ".com.google.Chrome.",
];

/// Summary counts produced by [`sweep_stale_profiles`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SweepReport {
    pub removed: usize,
    pub skipped_active: usize,
    pub skipped_unrelated: usize,
    pub errors: usize,
}

/// Spawns a detached background sweep of the system temp directory at most once per process.
pub(crate) fn spawn_default_temp_dir_sweep_once() {
    if !STALE_PROFILE_SWEEP_STARTED.swap(true, Ordering::AcqRel) {
        let _sweep_task = tokio::task::spawn_blocking(sweep_default_temp_dir);
    }
}

/// Sweeps stale temporary browser profiles from the system temp directory.
pub(crate) fn sweep_default_temp_dir() -> SweepReport {
    let base_dir = std::env::temp_dir();
    sweep_stale_profiles(&base_dir, DEFAULT_STALE_PROFILE_AGE)
}

/// Scans `base_dir` without following symlinks and removes genuinely stale
/// `seleniumbase-rs` / Chromium temporary profile directories.
pub(crate) fn sweep_stale_profiles(base_dir: &Path, min_age: Duration) -> SweepReport {
    let mut report = SweepReport::default();

    let Ok(base_meta) = fs::symlink_metadata(base_dir) else {
        tracing::debug!(
            base_dir = %base_dir.display(),
            "shield: skipping stale profile sweep because temp dir is unavailable"
        );
        return report;
    };
    if base_meta.file_type().is_symlink() || !base_meta.is_dir() {
        tracing::warn!(
            base_dir = %base_dir.display(),
            "shield: refusing stale profile sweep on symlink or non-directory base path"
        );
        return report;
    }

    let entries = match fs::read_dir(base_dir) {
        Ok(entries) => entries,
        Err(error) => {
            tracing::warn!(
                base_dir = %base_dir.display(),
                %error,
                "shield: failed to list temp directory for stale profile sweep"
            );
            report.errors = report.errors.saturating_add(1);
            return report;
        }
    };

    for entry in entries {
        let Ok(entry) = entry else {
            report.errors = report.errors.saturating_add(1);
            continue;
        };
        process_candidate(&entry, min_age, &mut report);
    }

    if report.removed > 0 || report.errors > 0 {
        tracing::info!(
            removed = report.removed,
            skipped_active = report.skipped_active,
            skipped_unrelated = report.skipped_unrelated,
            errors = report.errors,
            "shield: stale profile sweep finished"
        );
    } else {
        tracing::debug!(
            removed = report.removed,
            skipped_active = report.skipped_active,
            skipped_unrelated = report.skipped_unrelated,
            "shield: stale profile sweep finished with nothing to remove"
        );
    }

    report
}

fn process_candidate(entry: &fs::DirEntry, min_age: Duration, report: &mut SweepReport) {
    let Ok(file_type) = entry.file_type() else {
        report.errors = report.errors.saturating_add(1);
        return;
    };
    if file_type.is_symlink() || !file_type.is_dir() {
        report.skipped_unrelated = report.skipped_unrelated.saturating_add(1);
        return;
    }

    let name = entry.file_name();
    let Some(name_str) = name.to_str() else {
        report.skipped_unrelated = report.skipped_unrelated.saturating_add(1);
        return;
    };
    if !matches_profile_prefix(name_str) {
        report.skipped_unrelated = report.skipped_unrelated.saturating_add(1);
        return;
    }

    let path = entry.path();
    match is_profile_stale(&path, min_age) {
        StaleCheck::Stale => match fs::remove_dir_all(&path) {
            Ok(()) => {
                report.removed = report.removed.saturating_add(1);
            }
            Err(error) => {
                tracing::warn!(
                    profile_dir = %path.display(),
                    %error,
                    "shield: failed to remove stale profile directory"
                );
                report.errors = report.errors.saturating_add(1);
            }
        },
        StaleCheck::Active => {
            report.skipped_active = report.skipped_active.saturating_add(1);
        }
    }
}

enum StaleCheck {
    Stale,
    Active,
}

fn matches_profile_prefix(name: &str) -> bool {
    STALE_PROFILE_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

fn is_profile_stale(profile_dir: &Path, min_age: Duration) -> StaleCheck {
    let lock_path = profile_dir.join("SingletonLock");
    match fs::symlink_metadata(&lock_path) {
        Ok(lock_meta) => {
            let pid = read_lock_pid(&lock_path, &lock_meta);
            match pid {
                Some(pid) if !is_pid_alive(pid) => StaleCheck::Stale,
                _ => StaleCheck::Active,
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            let Ok(meta) = fs::symlink_metadata(profile_dir) else {
                return StaleCheck::Active;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return StaleCheck::Active;
            }
            if min_age.is_zero() {
                return StaleCheck::Stale;
            }
            let Ok(modified) = meta.modified() else {
                return StaleCheck::Active;
            };
            let Ok(elapsed) = SystemTime::now().duration_since(modified) else {
                return StaleCheck::Active;
            };
            if elapsed >= min_age {
                StaleCheck::Stale
            } else {
                StaleCheck::Active
            }
        }
        Err(_) => StaleCheck::Active,
    }
}

fn read_lock_pid(lock_path: &Path, lock_meta: &fs::Metadata) -> Option<u32> {
    if lock_meta.file_type().is_symlink() {
        return match fs::read_link(lock_path) {
            Ok(target) => {
                let text = target.to_string_lossy();
                parse_pid_suffix(text.as_ref())
            }
            Err(error) => {
                tracing::debug!(lock = %lock_path.display(), %error, "shield: failed to read SingletonLock symlink");
                None
            }
        };
    }
    if lock_meta.is_file() {
        return match fs::read_to_string(lock_path) {
            Ok(contents) => {
                let trimmed = contents.trim();
                if let Ok(pid) = trimmed.parse::<u32>() {
                    Some(pid)
                } else {
                    parse_pid_suffix(trimmed)
                }
            }
            Err(error) => {
                tracing::debug!(lock = %lock_path.display(), %error, "shield: failed to read SingletonLock file");
                None
            }
        };
    }
    None
}

fn parse_pid_suffix(text: &str) -> Option<u32> {
    let (_, tail) = text.rsplit_once('-')?;
    tail.trim().parse::<u32>().ok().filter(|&pid| pid > 0)
}

fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let Ok(output) = std::process::Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "pid="])
            .output()
        else {
            return true;
        };
        output.status.success() && !String::from_utf8_lossy(&output.stdout).trim().is_empty()
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn sweeps_dead_profiles_and_spares_active_unrelated_and_symlinks() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().expect("create temp directory");
        let dead_dir = root.path().join("sb-cdp-dead01");
        fs::create_dir(&dead_dir).expect("create directory");
        symlink("localhost-999999999", dead_dir.join("SingletonLock"))
            .expect("symlink should succeed");

        let live_dir = root.path().join("sb-cdp-live01");
        fs::create_dir(&live_dir).expect("create directory");
        symlink(
            format!("localhost-{}", std::process::id()),
            live_dir.join("SingletonLock"),
        )
        .expect("symlink should succeed");

        let unlocked_recent = root.path().join("sb-cdp-recent01");
        fs::create_dir(&unlocked_recent).expect("create directory");

        let unrelated = root.path().join("user-notes");
        fs::create_dir(&unrelated).expect("create directory");

        let target_root = tempfile::tempdir().expect("create temp directory");
        let target_dir = target_root.path().join("real-target");
        fs::create_dir(&target_dir).expect("create directory");
        let symlink_profile = root.path().join("sb-cdp-symlink01");
        symlink(&target_dir, &symlink_profile).expect("symlink should succeed");

        let report = sweep_stale_profiles(root.path(), Duration::from_secs(3_600));
        assert_eq!(report.removed, 1);
        assert_eq!(report.skipped_active, 2);
        assert_eq!(report.skipped_unrelated, 2);
        assert_eq!(report.errors, 0);

        assert!(!dead_dir.exists());
        assert!(live_dir.exists());
        assert!(unlocked_recent.exists());
        assert!(unrelated.exists());
        assert!(target_dir.exists());
        assert!(symlink_profile.symlink_metadata().is_ok());

        let zero_age_report = sweep_stale_profiles(root.path(), Duration::ZERO);
        assert_eq!(zero_age_report.removed, 1);
        assert!(!unlocked_recent.exists());
        assert!(live_dir.exists());
    }
}
