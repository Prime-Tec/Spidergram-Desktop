use std::fs;
use std::path::PathBuf;

use tauri::{AppHandle, Manager};

const ENTROPY: &[u8] = b"spidergram-desktop/dpapi/v1";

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

#[tauri::command]
pub fn spider_store_save(app: AppHandle, slot: String, value: String) -> Result<(), String> {
  let path = slot_path(&app, &slot)?;
  let protected = protect(value.as_bytes())?;
  let tmp = path.with_extension("dpapi.tmp");
  fs::write(&tmp, &protected).map_err(|e| format!("write tmp failed: {e}"))?;
  if path.exists() {
    let _ = fs::remove_file(&path);
  }
  fs::rename(&tmp, &path).map_err(|e| format!("rename failed: {e}"))?;
  Ok(())
}

#[tauri::command]
pub fn spider_store_remove(app: AppHandle, slot: String) -> Result<(), String> {
  let path = slot_path(&app, &slot)?;
  if path.exists() {
    fs::remove_file(&path).map_err(|e| format!("remove failed: {e}"))?;
  }
  Ok(())
}
