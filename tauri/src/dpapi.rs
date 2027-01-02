use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

use tauri::{AppHandle, Manager, WebviewWindow};

const ENTROPY: &[u8] = b"spidergram-desktop/dpapi/v1";

struct AccountLockEntry {
  instance_id: String,
  window_label: String,
  #[allow(dead_code)]
  file: File,
}

static ACCOUNT_LOCKS: LazyLock<Mutex<HashMap<String, AccountLockEntry>>> =
  LazyLock::new(|| Mutex::new(HashMap::new()));

fn is_valid_slot(slot: &str) -> bool {
  !slot.is_empty()
    && slot.len() <= 64
    && slot
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn slot_path(app: &AppHandle, slot: &str) -> Result<PathBuf, String> {
  if !is_valid_slot(slot) {
    return Err("invalid storage slot".to_string());
  }
  let dir = app
    .path()
    .app_local_data_dir()
    .map_err(|e| format!("app_local_data_dir failed: {e}"))?
    .join("spider_dpapi");
  fs::create_dir_all(&dir).map_err(|e| format!("create_dir_all failed: {e}"))?;
  Ok(dir.join(format!("{slot}.dpapi")))
}

#[cfg(target_os = "windows")]
fn protect(plain: &[u8]) -> Result<Vec<u8>, String> {
  use std::ptr;
  use windows_sys::Win32::Foundation::LocalFree;
  use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
  };

  let mut in_blob = CRYPT_INTEGER_BLOB {
    cbData: u32::try_from(plain.len()).map_err(|_| "payload too large".to_string())?,
    pbData: plain.as_ptr() as *mut u8,
  };
  let mut entropy_blob = CRYPT_INTEGER_BLOB {
    cbData: ENTROPY.len() as u32,
    pbData: ENTROPY.as_ptr() as *mut u8,
  };
  let mut out_blob = CRYPT_INTEGER_BLOB {
    cbData: 0,
    pbData: ptr::null_mut(),
  };

  let ok = unsafe {
    CryptProtectData(
      &mut in_blob,
      ptr::null(),
      &mut entropy_blob,
      ptr::null_mut(),
      ptr::null_mut(),
      CRYPTPROTECT_UI_FORBIDDEN,
      &mut out_blob,
    )
  };
  if ok == 0 || out_blob.pbData.is_null() {
    return Err("CryptProtectData failed".to_string());
  }
  let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
  let protected = slice.to_vec();
  unsafe {
    LocalFree(out_blob.pbData as _);
  }
  Ok(protected)
}

#[cfg(target_os = "windows")]
fn unprotect(protected: &[u8]) -> Result<Vec<u8>, String> {
  use std::ptr;
  use windows_sys::Win32::Foundation::LocalFree;
  use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
  };

  let mut in_blob = CRYPT_INTEGER_BLOB {
    cbData: u32::try_from(protected.len()).map_err(|_| "payload too large".to_string())?,
    pbData: protected.as_ptr() as *mut u8,
  };
  let mut entropy_blob = CRYPT_INTEGER_BLOB {
    cbData: ENTROPY.len() as u32,
    pbData: ENTROPY.as_ptr() as *mut u8,
  };
  let mut out_blob = CRYPT_INTEGER_BLOB {
    cbData: 0,
    pbData: ptr::null_mut(),
  };

  let ok = unsafe {
    CryptUnprotectData(
      &mut in_blob,
      ptr::null_mut(),
      &mut entropy_blob,
      ptr::null_mut(),
      ptr::null_mut(),
      CRYPTPROTECT_UI_FORBIDDEN,
      &mut out_blob,
    )
  };
  if ok == 0 || out_blob.pbData.is_null() {
    return Err("CryptUnprotectData failed".to_string());
  }
  let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
  let plain = slice.to_vec();
  unsafe {
    LocalFree(out_blob.pbData as _);
  }
  Ok(plain)
}

#[cfg(not(target_os = "windows"))]
fn protect(plain: &[u8]) -> Result<Vec<u8>, String> {
  Ok(plain.to_vec())
}

#[cfg(not(target_os = "windows"))]
fn unprotect(protected: &[u8]) -> Result<Vec<u8>, String> {
  Ok(protected.to_vec())
}

#[tauri::command]
pub fn spider_store_load(app: AppHandle, slot: String) -> Result<Option<String>, String> {
  let path = slot_path(&app, &slot)?;
  if !path.exists() {
    return Ok(None);
  }
  let bytes = fs::read(&path).map_err(|e| format!("read failed: {e}"))?;
  let plain = unprotect(&bytes)?;
  let text = String::from_utf8(plain).map_err(|e| format!("utf8 decode failed: {e}"))?;
  Ok(Some(text))
}

fn save_protected_slot_at(path: &Path, value: &str) -> Result<(), String> {
  let protected = protect(value.as_bytes())?;
  let tmp = path.with_extension("dpapi.tmp");
  {
    let mut f = File::create(&tmp).map_err(|e| format!("create tmp failed: {e}"))?;
    f.write_all(&protected).map_err(|e| format!("write tmp failed: {e}"))?;
    f.sync_all().map_err(|e| format!("sync tmp failed: {e}"))?;
  }
  fs::rename(&tmp, path).map_err(|e| format!("rename failed: {e}"))?;
  Ok(())
}

#[tauri::command]
pub fn spider_store_save(app: AppHandle, slot: String, value: String) -> Result<(), String> {
  let path = slot_path(&app, &slot)?;
  save_protected_slot_at(&path, &value)
}

#[tauri::command]
pub fn spider_store_remove(app: AppHandle, slot: String) -> Result<(), String> {
  let path = slot_path(&app, &slot)?;
  if path.exists() {
    if let Ok(meta) = fs::metadata(&path) {
      let len = meta.len().min(4 * 1024 * 1024) as usize;
      if len > 0 {
        if let Ok(mut f) = OpenOptions::new().write(true).open(&path) {
          let zeros = vec![0u8; len];
          let _ = f.write_all(&zeros);
          let _ = f.sync_all();
        }
      }
    }
    fs::remove_file(&path).map_err(|e| format!("remove failed: {e}"))?;
  }
  Ok(())
}

#[tauri::command]
pub fn spider_store_list_prefix(app: AppHandle, prefix: String) -> Result<Vec<String>, String> {
  if !is_valid_slot(&prefix) {
    return Err("invalid slot prefix".to_string());
  }
  let dir = app
    .path()
    .app_local_data_dir()
    .map_err(|e| format!("app_local_data_dir failed: {e}"))?
    .join("spider_dpapi");
  if !dir.exists() {
    return Ok(Vec::new());
  }
  let mut out = Vec::new();
  let entries = fs::read_dir(&dir).map_err(|e| format!("read_dir failed: {e}"))?;
  for entry in entries.flatten() {
    if let Some(name) = entry.file_name().to_str() {
      if let Some(slot) = name.strip_suffix(".dpapi") {
        if slot.starts_with(&prefix) {
          out.push(slot.to_string());
        }
      }
    }
  }
  Ok(out)
}

#[cfg(target_os = "windows")]
fn open_exclusive_lock_file(path: &PathBuf) -> std::io::Result<File> {
  use std::os::windows::fs::OpenOptionsExt;
  OpenOptions::new()
    .read(true)
    .write(true)
    .create(true)
    .share_mode(0)
    .open(path)
}

#[cfg(not(target_os = "windows"))]
fn open_exclusive_lock_file(path: &PathBuf) -> std::io::Result<File> {
  OpenOptions::new()
    .read(true)
    .write(true)
    .create(true)
    .open(path)
}

fn acquire_account_lock_in_dir(
  dir: &Path,
  window_label: &str,
  owner_uid: String,
  instance_id: String,
) -> Result<bool, String> {
  if !is_valid_slot(&owner_uid) || !is_valid_slot(&instance_id) {
    return Err("invalid lock args".to_string());
  }
  let mut map = ACCOUNT_LOCKS.lock().map_err(|_| "lock poisoned".to_string())?;
  // In-process mutual exclusion across WebViews is enforced by the Web Lock acquired
  // before calling acquireProcessLock. When a WebView reloads or terminates without
  // reaching release, the new Web Lock holder reclaims this process's lock entry while
  // preserving the exclusive OS file handle against sibling OS processes.
  if let Some(existing) = map.get_mut(&owner_uid) {
    existing.instance_id = instance_id;
    existing.window_label = window_label.to_string();
    return Ok(true);
  }
  fs::create_dir_all(dir).map_err(|e| format!("create_dir_all failed: {e}"))?;
  let lock_path = dir.join(format!("account_{owner_uid}.lock"));
  match open_exclusive_lock_file(&lock_path) {
    Ok(file) => {
      map.insert(
        owner_uid,
        AccountLockEntry {
          instance_id,
          window_label: window_label.to_string(),
          file,
        },
      );
      Ok(true)
    }
    // ERROR_SHARING_VIOLATION and ERROR_LOCK_VIOLATION: another process has the file
    Err(e) if cfg!(target_os = "windows") && matches!(e.raw_os_error(), Some(32 | 33)) => Ok(false),
    Err(e) => Err(format!("lock open failed: {e}")),
  }
}

/// Releases all in-process account lock entries still owned by `window_label` when a
/// window is destroyed. Entries already reclaimed by another window are preserved.
pub fn release_account_locks_for_window(window_label: &str) {
  if let Ok(mut map) = ACCOUNT_LOCKS.lock() {
    map.retain(|_, entry| entry.window_label != window_label);
  }
}

/// Acquires an exclusive OS-process lock for one Telegram account so sibling app
/// processes never run duplicate SpiderV2Engine instances over the same IndexedDB.
#[tauri::command]
pub fn spider_account_lock_acquire(
  app: AppHandle,
  window: WebviewWindow,
  owner_uid: String,
  instance_id: String,
) -> Result<bool, String> {
  let dir = app
    .path()
    .app_local_data_dir()
    .map_err(|e| format!("app_local_data_dir failed: {e}"))?
    .join("spider_dpapi");
  acquire_account_lock_in_dir(&dir, window.label(), owner_uid, instance_id)
}

#[tauri::command]
pub fn spider_account_lock_release(owner_uid: String, instance_id: String) -> Result<(), String> {
  let mut map = ACCOUNT_LOCKS.lock().map_err(|_| "lock poisoned".to_string())?;
  let should_remove = map
    .get(&owner_uid)
    .map(|e| e.instance_id == instance_id)
    .unwrap_or(false);
  if should_remove {
    map.remove(&owner_uid);
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn account_lock_reclaims_after_webview_reload_and_releases_on_window_destroy() {
    let tmp_dir = std::env::temp_dir().join(format!("spider_dpapi_lock_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    let uid = "99001122".to_string();

    // Window 1 acquires lock
    assert_eq!(
      acquire_account_lock_in_dir(&tmp_dir, "win_a", uid.clone(), "inst_1".to_string()).unwrap(),
      true
    );
    // Sibling OS process trying to open the same lock file exclusively is blocked on Windows
    #[cfg(target_os = "windows")]
    {
      let lock_path = tmp_dir.join(format!("account_{uid}.lock"));
      assert!(open_exclusive_lock_file(&lock_path).is_err());
    }
    // WebView reloads / crashes without release -> new instance in same process reclaims entry
    assert_eq!(
      acquire_account_lock_in_dir(&tmp_dir, "win_b", uid.clone(), "inst_2".to_string()).unwrap(),
      true
    );
    // Destroying old win_a must NOT release win_b's reclaimed entry
    release_account_locks_for_window("win_a");
    {
      let map = ACCOUNT_LOCKS.lock().unwrap();
      let entry = map.get(&uid).expect("win_b entry must remain");
      assert_eq!(entry.instance_id, "inst_2");
      assert_eq!(entry.window_label, "win_b");
    }
    // Destroying win_b releases the entry and closes the OS file handle cleanly
    release_account_locks_for_window("win_b");
    {
      let map = ACCOUNT_LOCKS.lock().unwrap();
      assert!(!map.contains_key(&uid));
    }
    let lock_path = tmp_dir.join(format!("account_{uid}.lock"));
    assert!(open_exclusive_lock_file(&lock_path).is_ok());
    let _ = fs::remove_dir_all(&tmp_dir);
  }

  #[test]
  fn save_protected_slot_replaces_existing_file_atomically() {
    let tmp_dir = std::env::temp_dir().join(format!("spider_dpapi_slot_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();
    let slot_file = tmp_dir.join("spider_keys_v2_1001.dpapi");

    save_protected_slot_at(&slot_file, "{\"v\":1}").unwrap();
    let raw1 = fs::read(&slot_file).unwrap();
    assert_eq!(String::from_utf8(unprotect(&raw1).unwrap()).unwrap(), "{\"v\":1}");

    save_protected_slot_at(&slot_file, "{\"v\":2,\"k\":\"updated\"}").unwrap();
    let raw2 = fs::read(&slot_file).unwrap();
    assert_eq!(
      String::from_utf8(unprotect(&raw2).unwrap()).unwrap(),
      "{\"v\":2,\"k\":\"updated\"}"
    );
    assert!(!slot_file.with_extension("dpapi.tmp").exists());

    let _ = fs::remove_dir_all(&tmp_dir);
  }
}
