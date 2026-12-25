pub mod file_decoys;
pub mod system_decoys;

use crate::models::{DecoyEntry, DecoyKind, DecoyStatus};
use crate::state::AppState;
use std::fs;
use std::path::Path;

#[allow(unused_imports)]
pub use file_decoys::{create_custom_decoy, decoy_root_dir, restore_file_decoy};
#[allow(unused_imports)]
pub use system_decoys::{
    create_windows_credential_trap, delete_registry_trap, delete_windows_credential_trap,
    ensure_named_pipe_trap_started, ensure_registry_trap, ensure_registry_trap_watcher_started,
    start_default_named_pipe_traps, start_named_pipe_listener, start_registry_trap_watcher,
    verify_credential_trap_exists, verify_named_pipe_trap_exists, verify_registry_trap_exists,
    NamedPipeHitCallback, RegistryHitCallback,
};

pub fn create_default_decoys(data_dir: &Path) -> Result<Vec<DecoyEntry>, String> {
    create_default_decoys_filtered(data_dir, true, &[], &[])
}

pub fn create_default_decoys_filtered(
    data_dir: &Path,
    include_system_traps: bool,
    disabled_categories: &[String],
    disabled_paths_lower: &[String],
) -> Result<Vec<DecoyEntry>, String> {
    let mut entries = file_decoys::create_file_decoys_filtered(
        data_dir,
        disabled_categories,
        disabled_paths_lower,
    )?;
    if include_system_traps {
        entries.extend(system_decoys::create_default_credential_decoys_filtered(
            disabled_categories,
            disabled_paths_lower,
        ));
        entries.extend(system_decoys::create_default_registry_decoys_filtered(
            disabled_categories,
            disabled_paths_lower,
        ));
        entries.extend(system_decoys::create_default_named_pipe_decoys_filtered(
            disabled_categories,
            disabled_paths_lower,
        ));
    }
    Ok(entries)
}

pub fn verify_decoys_integrity(state: &AppState) -> Result<Vec<DecoyEntry>, String> {
    let updated = {
        let mut decoys = state
            .decoys
            .lock()
            .map_err(|_| "Не удалось заблокировать список приманок".to_string())?;

        for d in decoys.iter_mut() {
            let exists = match d.kind {
                DecoyKind::File => Path::new(&d.path).exists(),
                DecoyKind::CredentialManager => verify_credential_trap_exists(&d.path),
                DecoyKind::RegistryTrap => verify_registry_trap_exists(&d.path),
                DecoyKind::NamedPipe => verify_named_pipe_trap_exists(&d.path),
            };

            if exists {
                if d.status == DecoyStatus::Missing {
                    d.status = DecoyStatus::Active;
                }
            } else {
                d.status = DecoyStatus::Missing;
            }
        }

        decoys.clone()
    };

    state.sync_decoy_paths();
    Ok(updated)
}

pub fn cleanup_test_decoys(state: &AppState, prefix: &str) -> Result<usize, String> {
    if prefix.trim().is_empty() {
        return Ok(0);
    }
    let prefix_lower = prefix.to_lowercase();
    let mut removed_entries = Vec::new();

    if let Ok(mut decoys) = state.decoys.lock() {
        let mut i = 0;
        while i < decoys.len() {
            let matches = decoys[i].name.to_lowercase().contains(&prefix_lower)
                || decoys[i].path.to_lowercase().contains(&prefix_lower);
            if matches {
                removed_entries.push(decoys.remove(i));
            } else {
                i += 1;
            }
        }
    }

    let count = removed_entries.len();
    for entry in removed_entries {
        match entry.kind {
            DecoyKind::File => {
                state.suppress_decoy_path(&entry.path, 2500);
                let _ = fs::remove_file(&entry.path);
            }
            DecoyKind::CredentialManager => {
                delete_windows_credential_trap(&entry.path);
            }
            DecoyKind::RegistryTrap => {
                delete_registry_trap(&entry.path);
            }
            DecoyKind::NamedPipe => {}
        }
    }

    state.sync_decoy_paths();
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn filtered_decoys_skip_system_traps_and_disabled_categories() {
        let dir = std::env::temp_dir().join(format!("hs_decoy_filter_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        let entries = create_default_decoys_filtered(
            &dir,
            false,
            &["CanaryDocs".to_string()],
            &[],
        )
        .expect("filtered decoys");

        assert!(entries.iter().all(|d| d.kind == DecoyKind::File));
        for d in &entries {
            if d.category == crate::models::DecoyCategory::CanaryDocs {
                assert!(!d.enabled);
                assert!(!Path::new(&d.path).exists());
            } else {
                assert!(d.enabled);
                assert!(Path::new(&d.path).exists());
            }
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
