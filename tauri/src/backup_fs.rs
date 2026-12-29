use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use tauri::{AppHandle, Manager};
use uuid::Uuid;

struct OpenBackupFile {
  file: File,
  tmp_path: PathBuf,
  final_path: PathBuf,
}

static OPEN_BACKUPS: LazyLock<Mutex<HashMap<String, OpenBackupFile>>> =
  LazyLock::new(|| Mutex::new(HashMap::new()));

/// Strict whitelist for backup filenames created or pruned by Spidergram.
fn is_valid_backup_filename(name: &str) -> bool {
  if name.len() < 16 || name.len() > 128 {
    return false;
  }
  if !name.starts_with("spidergram-") || !name.ends_with(".spiderbackup") {
    return false;
  }
  if name.contains('/') || name.contains('\\') || name.contains("..") {
    return false;
  }
  name
    .bytes()
    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

fn resolve_backup_dir(app: &AppHandle, dir_path: &str) -> Result<PathBuf, String> {
  let trimmed = dir_path.trim();
  let dir = if trimmed.is_empty() {
    default_backup_dir_path(app)?
  } else {
    PathBuf::from(trimmed)
  };
  if !dir.is_absolute() {
    return Err("backup directory must be an absolute path".to_string());
  }
  fs::create_dir_all(&dir).map_err(|e| format!("cannot create backup folder: {e}"))?;
  Ok(dir)
}

fn default_backup_dir_path(app: &AppHandle) -> Result<PathBuf, String> {
  if let Ok(docs) = app.path().document_dir() {
    return Ok(docs.join("Spidergram Backups"));
  }
  let local = app
    .path()
    .app_local_data_dir()
    .map_err(|e| format!("cannot resolve backup directory: {e}"))?;
  Ok(local.join("Spidergram Backups"))
}

#[tauri::command]
pub fn spider_default_backup_dir(app: AppHandle) -> Result<String, String> {
  let dir = default_backup_dir_path(&app)?;
  Ok(dir.to_string_lossy().to_string())
}

#[tauri::command]
pub fn spider_backup_begin(
  app: AppHandle,
  dir_path: String,
  file_name: String,
) -> Result<String, String> {
  if !is_valid_backup_filename(&file_name) {
    return Err("invalid backup filename".to_string());
  }
  let dir = resolve_backup_dir(&app, &dir_path)?;
  let final_path = dir.join(&file_name);
  let tmp_path = dir.join(format!("{file_name}.tmp"));
  let file = File::create(&tmp_path).map_err(|e| format!("cannot create temp backup file: {e}"))?;
  let handle = Uuid::new_v4().to_string();
  let mut guard = OPEN_BACKUPS
    .lock()
    .map_err(|_| "backup file lock poisoned".to_string())?;
  guard.insert(
    handle.clone(),
    OpenBackupFile {
      file,
      tmp_path,
      final_path,
    },
  );
  Ok(handle)
}

#[tauri::command]
pub fn spider_backup_write_chunk(handle: String, data_b64: String) -> Result<(), String> {
  let bytes = BASE64
    .decode(data_b64.as_bytes())
    .map_err(|e| format!("invalid chunk base64: {e}"))?;
  let mut guard = OPEN_BACKUPS
    .lock()
    .map_err(|_| "backup file lock poisoned".to_string())?;
  let entry = guard
    .get_mut(&handle)
    .ok_or_else(|| "unknown backup handle".to_string())?;
  entry
    .file
    .write_all(&bytes)
    .map_err(|e| format!("write chunk failed: {e}"))
}

#[tauri::command]
pub fn spider_backup_finish(handle: String) -> Result<String, String> {
  let mut entry = {
    let mut guard = OPEN_BACKUPS
      .lock()
      .map_err(|_| "backup file lock poisoned".to_string())?;
    guard
      .remove(&handle)
      .ok_or_else(|| "unknown backup handle".to_string())?
  };
  let flush_res = entry
    .file
    .flush()
    .map_err(|e| format!("flush backup failed: {e}"))
    .and_then(|_| {
      entry
        .file
        .sync_all()
        .map_err(|e| format!("sync backup failed: {e}"))
    });
  drop(entry.file);
  if let Err(err) = flush_res {
    let _ = fs::remove_file(&entry.tmp_path);
    return Err(err);
  }

  if entry.final_path.exists() {
    let _ = fs::remove_file(&entry.final_path);
  }
  if let Err(e) = fs::rename(&entry.tmp_path, &entry.final_path) {
    let _ = fs::remove_file(&entry.tmp_path);
    return Err(format!("rename backup failed: {e}"));
  }
  Ok(entry.final_path.to_string_lossy().to_string())
}

#[tauri::command]
pub fn spider_backup_abort(handle: String) -> Result<(), String> {
  let entry = {
    let mut guard = OPEN_BACKUPS
      .lock()
      .map_err(|_| "backup file lock poisoned".to_string())?;
    guard.remove(&handle)
  };
  if let Some(open) = entry {
    drop(open.file);
    let _ = fs::remove_file(&open.tmp_path);
  }
  Ok(())
}

#[tauri::command]
pub fn spider_delete_backup_file(
  app: AppHandle,
  dir_path: String,
  file_name: String,
) -> Result<(), String> {
  if !is_valid_backup_filename(&file_name) {
    return Err("invalid backup filename".to_string());
  }
  let dir = if dir_path.trim().is_empty() {
    default_backup_dir_path(&app)?
  } else {
    PathBuf::from(dir_path.trim())
  };
  let target = dir.join(&file_name);
  if Path::new(&target).exists() {
    fs::remove_file(&target).map_err(|e| format!("delete old backup failed: {e}"))?;
  }
  Ok(())
}
