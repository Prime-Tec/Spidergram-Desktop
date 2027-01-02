use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use ring::constant_time::verify_slices_are_equal;
use ring::digest::{Context as DigestContext, SHA256};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};

use crate::relay::RelayHttpResult;

const GITHUB_RELEASE_BASE: &str =
  "https://github.com/Prime-Tec/Spidergram-Desktop/releases";
const GITHUB_DOWNLOAD_BASE: &str =
  "https://github.com/Prime-Tec/Spidergram-Desktop/releases/download";
const LATEST_MANIFEST_URL: &str =
  "https://github.com/Prime-Tec/Spidergram-Desktop/releases/latest/download/update.json";
const LATEST_SIG_URL: &str =
  "https://github.com/Prime-Tec/Spidergram-Desktop/releases/latest/download/update.json.sig";

const UPDATE_DOMAIN_PREFIX: &[u8] = b"spidergram/update/1\0";
const PLATFORM_DESKTOP: &str = "desktop";
const MAX_MANIFEST_BYTES: usize = 64 * 1024;
const MAX_SIG_BYTES: usize = 512;
const MAX_UPDATE_BYTES: u64 = 250 * 1024 * 1024;
const ALLOWED_ASSETS: [&str; 2] = ["Spidergram-Setup.exe", "Spidergram-portable.exe"];

/// Primary 32-byte Ed25519 public key for signed updates (A1).
/// Matches `PRIMARY_PUBLIC_KEY_HEX` in Android `SpiderUpdateVerify.java` and TS `updateVerify.ts`.
const PRIMARY_PUBLIC_KEY: [u8; 32] = [
  0xc1, 0xc5, 0xe8, 0x7f, 0xae, 0x8e, 0x1f, 0x1f,
  0x9b, 0xf6, 0x15, 0xdd, 0x51, 0x56, 0x48, 0xad,
  0x68, 0x3e, 0x0d, 0x4a, 0xca, 0x9f, 0x59, 0xf3,
  0xc1, 0x80, 0x89, 0x45, 0x0d, 0x6f, 0x2a, 0xe2,
];

/// Backup 32-byte Ed25519 public key for signed updates (A1).
/// Matches `BACKUP_PUBLIC_KEY_HEX` in Android `SpiderUpdateVerify.java` and TS `updateVerify.ts`.
const BACKUP_PUBLIC_KEY: [u8; 32] = [
  0x36, 0x65, 0x26, 0x80, 0x19, 0x5e, 0x85, 0x33,
  0x8a, 0x8b, 0x8b, 0xff, 0xc2, 0x58, 0x94, 0x9b,
  0x3c, 0x37, 0x94, 0x2c, 0x6b, 0x3d, 0x4b, 0x62,
  0x00, 0x6c, 0x07, 0xd4, 0x18, 0xfb, 0x96, 0x4d,
];

static UPDATE_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

static API_DIRECT_CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
  reqwest::Client::builder()
    .no_proxy()
    .connect_timeout(Duration::from_secs(10))
    .timeout(Duration::from_secs(25))
    .user_agent("Spidergram-Desktop")
    .build()
    .expect("direct github api client")
});

static API_PROXY_CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
  reqwest::Client::builder()
    .connect_timeout(Duration::from_secs(12))
    .timeout(Duration::from_secs(30))
    .user_agent("Spidergram-Desktop")
    .build()
    .expect("proxy github api client")
});

static DL_DIRECT_CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
  reqwest::Client::builder()
    .no_proxy()
    .connect_timeout(Duration::from_secs(15))
    .timeout(Duration::from_secs(600))
    .user_agent("Spidergram-Desktop")
    .build()
    .expect("direct download client")
});

static DL_PROXY_CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
  reqwest::Client::builder()
    .connect_timeout(Duration::from_secs(15))
    .timeout(Duration::from_secs(600))
    .user_agent("Spidergram-Desktop")
    .build()
    .expect("proxy download client")
});

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdaterInfo {
  pub version: String,
  pub is_portable: bool,
  pub can_self_update: bool,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateProgressEvent {
  pub stage: String,
  pub downloaded: u64,
  pub total: u64,
  pub percent: u8,
}

#[derive(Debug, Deserialize, Serialize)]
struct SignedUpdateAsset {
  sha256: String,
  #[serde(default)]
  size: u64,
}

#[derive(Debug, Deserialize, Serialize)]
struct SignedUpdateManifest {
  version: String,
  #[serde(default)]
  tag: Option<String>,
  #[serde(default)]
  notes: Option<String>,
  #[serde(default)]
  html_url: Option<String>,
  assets: HashMap<String, SignedUpdateAsset>,
}

struct UpdateGuard;

impl UpdateGuard {
  fn acquire() -> Result<Self, String> {
    if UPDATE_IN_PROGRESS
      .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
      .is_ok()
    {
      Ok(Self)
    } else {
      Err("Обновление уже загружается.".to_string())
    }
  }
}

impl Drop for UpdateGuard {
  fn drop(&mut self) {
    UPDATE_IN_PROGRESS.store(false, Ordering::SeqCst);
  }
}

fn detect_is_portable(exe_path: &Path) -> bool {
  let Some(dir) = exe_path.parent() else {
    return true;
  };
  let has_uninstaller = dir.join("uninstall.exe").exists()
    || dir.join("Uninstall.exe").exists()
    || dir.join("unins000.exe").exists();
  !has_uninstaller
}

fn is_valid_tag(tag: &str) -> bool {
  if tag.len() < 2 || tag.len() > 40 || !tag.starts_with('v') {
    return false;
  }
  if tag.contains("..") {
    return false;
  }
  tag
    .bytes()
    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn is_allowed_asset(name: &str) -> bool {
  ALLOWED_ASSETS.contains(&name)
}

fn is_all_zero(bytes: &[u8]) -> bool {
  bytes.iter().fold(0u8, |acc, &b| acc | b) == 0
}

pub(crate) fn has_configured_keys() -> bool {
  !is_all_zero(&PRIMARY_PUBLIC_KEY) || !is_all_zero(&BACKUP_PUBLIC_KEY)
}

fn parse_hex_bytes(hex: &str, expected_len: usize) -> Option<Vec<u8>> {
  if hex.len() != expected_len * 2 {
    return None;
  }
  let mut out = Vec::with_capacity(expected_len);
  let raw = hex.as_bytes();
  for i in 0..expected_len {
    let hi = hex_nibble(raw[i * 2])?;
    let lo = hex_nibble(raw[i * 2 + 1])?;
    out.push((hi << 4) | lo);
  }
  Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
  match b {
    b'0'..=b'9' => Some(b - b'0'),
    b'a'..=b'f' => Some(b - b'a' + 10),
    b'A'..=b'F' => Some(b - b'A' + 10),
    _ => None,
  }
}

fn to_hex_lower(bytes: &[u8]) -> String {
  const HEX: &[u8; 16] = b"0123456789abcdef";
  let mut out = String::with_capacity(bytes.len() * 2);
  for &b in bytes {
    out.push(HEX[(b >> 4) as usize] as char);
    out.push(HEX[(b & 0x0f) as usize] as char);
  }
  out
}

/// Builds the domain-separated payload bytes signed by Ed25519 (byte-identical to Android):
/// `"spidergram/update/1\0" || platform_ascii || "\0" || exact_bytes_of_update_json`.
pub(crate) fn build_signing_payload(platform: &str, update_json_bytes: &[u8]) -> Option<Vec<u8>> {
  if update_json_bytes.is_empty() || (platform != "desktop" && platform != "android") {
    return None;
  }
  let mut out =
    Vec::with_capacity(UPDATE_DOMAIN_PREFIX.len() + platform.len() + 1 + update_json_bytes.len());
  out.extend_from_slice(UPDATE_DOMAIN_PREFIX);
  out.extend_from_slice(platform.as_bytes());
  out.push(0x00);
  out.extend_from_slice(update_json_bytes);
  Some(out)
}

/// Parses a detached `update.json.sig`: raw 64 bytes, trimmed standard/URL base64, or 128-char hex.
pub(crate) fn parse_signature(raw: &[u8]) -> Option<[u8; 64]> {
  if raw.is_empty() || raw.len() > MAX_SIG_BYTES {
    return None;
  }
  if raw.len() == 64 {
    let mut sig = [0u8; 64];
    sig.copy_from_slice(raw);
    return Some(sig);
  }
  let text = std::str::from_utf8(raw).ok()?;
  let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
  if clean.is_empty() {
    return None;
  }
  if clean.len() == 128 {
    if let Some(bytes) = parse_hex_bytes(&clean, 64) {
      let mut sig = [0u8; 64];
      sig.copy_from_slice(&bytes);
      return Some(sig);
    }
  }
  for decoded in [
    STANDARD.decode(&clean).ok(),
    STANDARD_NO_PAD.decode(&clean).ok(),
    URL_SAFE.decode(&clean).ok(),
    URL_SAFE_NO_PAD.decode(&clean).ok(),
  ] {
    if let Some(bytes) = decoded {
      if bytes.len() == 64 {
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&bytes);
        return Some(sig);
      }
    }
  }
  None
}

/// Verifies `update.json` signature against the embedded primary and backup Ed25519 keys.
pub(crate) fn verify_update_signature(
  update_json_bytes: &[u8],
  sig_bytes: &[u8],
  platform: &str,
) -> bool {
  verify_update_signature_with_keys(
    update_json_bytes,
    sig_bytes,
    platform,
    &PRIMARY_PUBLIC_KEY,
    &BACKUP_PUBLIC_KEY,
  )
}

/// Verifies `update.json` signature using `ring::signature::ED25519` against explicit keys.
/// All-zero keys are rejected (fail-closed).
pub(crate) fn verify_update_signature_with_keys(
  update_json_bytes: &[u8],
  sig_bytes: &[u8],
  platform: &str,
  primary_pub: &[u8; 32],
  backup_pub: &[u8; 32],
) -> bool {
  let Some(sig) = parse_signature(sig_bytes) else {
    return false;
  };
  let Some(payload) = build_signing_payload(platform, update_json_bytes) else {
    return false;
  };
  for pubkey in [primary_pub, backup_pub] {
    if is_all_zero(pubkey) {
      continue;
    }
    let verifier = UnparsedPublicKey::new(&ED25519, pubkey);
    if verifier.verify(&payload, &sig).is_ok() {
      return true;
    }
  }
  false
}

fn parse_semver(raw: &str) -> Option<([u64; 3], String)> {
  let clean = raw.trim().trim_start_matches(['v', 'V']);
  let (main, pre) = match clean.split_once('-') {
    Some((m, p)) => (m, p.to_string()),
    None => (clean, String::new()),
  };
  let segs: Vec<&str> = main.split('.').collect();
  if segs.len() < 2 || segs.len() > 3 {
    return None;
  }
  let major = segs[0].parse::<u64>().ok()?;
  let minor = segs[1].parse::<u64>().ok()?;
  let patch = if segs.len() == 3 {
    segs[2].parse::<u64>().ok()?
  } else {
    0
  };
  Some(([major, minor, patch], pre))
}

/// Returns true iff `candidate` is strictly newer than `current` (rejects equal and older versions).
pub(crate) fn is_strictly_newer_version(current: &str, candidate: &str) -> bool {
  let Some((c_nums, c_pre)) = parse_semver(current) else {
    return false;
  };
  let Some((n_nums, n_pre)) = parse_semver(candidate) else {
    return false;
  };
  for i in 0..3 {
    if n_nums[i] != c_nums[i] {
      return n_nums[i] > c_nums[i];
    }
  }
  if n_pre == c_pre {
    return false;
  }
  if n_pre.is_empty() && !c_pre.is_empty() {
    return true;
  }
  if !n_pre.is_empty() && c_pre.is_empty() {
    return false;
  }
  n_pre > c_pre
}

fn manifest_tag(manifest: &SignedUpdateManifest) -> String {
  if let Some(ref t) = manifest.tag {
    if !t.is_empty() {
      return t.clone();
    }
  }
  let v = manifest.version.trim();
  if v.starts_with('v') {
    v.to_string()
  } else {
    format!("v{v}")
  }
}

fn verify_and_parse_manifest_with_keys(
  json_bytes: &[u8],
  sig_bytes: &[u8],
  current_version: &str,
  platform: &str,
  primary_pub: &[u8; 32],
  backup_pub: &[u8; 32],
) -> Result<SignedUpdateManifest, String> {
  if !verify_update_signature_with_keys(json_bytes, sig_bytes, platform, primary_pub, backup_pub) {
    return Err("Подпись обновления не прошла проверку.".to_string());
  }
  let manifest: SignedUpdateManifest =
    serde_json::from_slice(json_bytes).map_err(|e| format!("Некорректный update.json: {e}"))?;
  if !is_strictly_newer_version(current_version, &manifest.version) {
    return Err("Версия в обновлении не выше установленной.".to_string());
  }
  let tag = manifest_tag(&manifest);
  if !is_valid_tag(&tag) {
    return Err("Некорректный тег в update.json.".to_string());
  }
  Ok(manifest)
}

async fn get_direct_or_proxy(
  direct: &reqwest::Client,
  proxy: &reqwest::Client,
  url: &str,
  accept: Option<&str>,
) -> Result<reqwest::Response, String> {
  let build = |client: &reqwest::Client| {
    let mut req = client.get(url);
    if let Some(a) = accept {
      req = req.header("Accept", a);
    }
    req
  };
  match build(direct).send().await {
    Ok(resp) => Ok(resp),
    Err(direct_err) => build(proxy)
      .send()
      .await
      .map_err(|proxy_err| format!("network error (direct: {direct_err}; proxy: {proxy_err})")),
  }
}

async fn fetch_bounded_https(url: &str, max_bytes: usize, accept: Option<&str>) -> Result<(u16, Vec<u8>), String> {
  let mut resp = get_direct_or_proxy(&API_DIRECT_CLIENT, &API_PROXY_CLIENT, url, accept).await?;
  let status = resp.status().as_u16();
  if resp.url().scheme() != "https" {
    return Err("Обновление отклонено: незащищённое соединение.".to_string());
  }
  if status != 200 {
    return Ok((status, Vec::new()));
  }
  let mut out = Vec::new();
  while let Some(chunk) = resp.chunk().await.map_err(|e| format!("read error: {e}"))? {
    if out.len().saturating_add(chunk.len()) > max_bytes {
      return Err("Ответ сервера превышает допустимый размер.".to_string());
    }
    out.extend_from_slice(&chunk);
  }
  Ok((status, out))
}

fn emit_progress(app: &AppHandle, stage: &str, downloaded: u64, total: u64) {
  let percent = if total > 0 {
    ((downloaded.saturating_mul(100)) / total).min(100) as u8
  } else {
    0
  };
  let _ = app.emit(
    "spider-update-progress",
    UpdateProgressEvent {
      stage: stage.to_string(),
      downloaded,
      total,
      percent,
    },
  );
}

#[tauri::command]
pub fn spider_updater_info() -> UpdaterInfo {
  let is_portable = std::env::current_exe()
    .map(|p| detect_is_portable(&p))
    .unwrap_or(true);
  UpdaterInfo {
    version: env!("CARGO_PKG_VERSION").to_string(),
    is_portable,
    can_self_update: cfg!(target_os = "windows"),
  }
}

/// Checks for a signed update manifest (`update.json` + `update.json.sig`) and verifies the
/// Ed25519 signature inside Rust via `ring` before returning anything to the frontend.
#[tauri::command]
pub async fn spider_check_update() -> Result<RelayHttpResult, String> {
  let (json_status, json_bytes) =
    fetch_bounded_https(LATEST_MANIFEST_URL, MAX_MANIFEST_BYTES, Some("application/json")).await?;
  if json_status == 404 {
    return Ok(RelayHttpResult {
      status: 404,
      body: String::new(),
      date_unix: None,
    });
  }
  if json_status != 200 {
    return Ok(RelayHttpResult {
      status: json_status,
      body: String::new(),
      date_unix: None,
    });
  }
  let (sig_status, sig_bytes) = fetch_bounded_https(LATEST_SIG_URL, MAX_SIG_BYTES, None).await?;
  if sig_status != 200 || !verify_update_signature(&json_bytes, &sig_bytes, PLATFORM_DESKTOP) {
    return Ok(RelayHttpResult {
      status: 403,
      body: "{\"error\":\"signature_invalid\"}".to_string(),
      date_unix: None,
    });
  }
  let manifest: SignedUpdateManifest = serde_json::from_slice(&json_bytes)
    .map_err(|e| format!("Некорректный update.json: {e}"))?;
  let tag = manifest_tag(&manifest);
  if !is_valid_tag(&tag) {
    return Ok(RelayHttpResult {
      status: 403,
      body: "{\"error\":\"invalid_tag\"}".to_string(),
      date_unix: None,
    });
  }
  let html_url = manifest
    .html_url
    .clone()
    .unwrap_or_else(|| format!("{GITHUB_RELEASE_BASE}/tag/{tag}"));
  let body = serde_json::json!({
    "verified": true,
    "version": manifest.version,
    "tag": tag,
    "notes": manifest.notes.unwrap_or_default(),
    "html_url": html_url,
    "assets": manifest.assets,
  })
  .to_string();
  Ok(RelayHttpResult { status: 200, body, date_unix: None })
}

#[tauri::command]
pub async fn spider_install_update(
  app: AppHandle,
  tag: String,
  asset_name: String,
) -> Result<(), String> {
  let _guard = UpdateGuard::acquire()?;

  if !cfg!(target_os = "windows") {
    return Err("Автоустановка обновлений поддерживается только на Windows.".to_string());
  }
  if !is_valid_tag(&tag) {
    return Err("Некорректный тег релиза.".to_string());
  }
  if !is_allowed_asset(&asset_name) {
    return Err("Неподдерживаемый файл обновления.".to_string());
  }

  let current_exe =
    std::env::current_exe().map_err(|e| format!("Не удалось определить путь к программе: {e}"))?;

  emit_progress(&app, "checksum", 0, 0);

  // Re-fetch and cryptographically verify update.json + update.json.sig in Rust (A1).
  let manifest_url = format!("{GITHUB_DOWNLOAD_BASE}/{tag}/update.json");
  let sig_url = format!("{GITHUB_DOWNLOAD_BASE}/{tag}/update.json.sig");
  let (m_status, json_bytes) =
    fetch_bounded_https(&manifest_url, MAX_MANIFEST_BYTES, Some("application/json")).await?;
  if m_status != 200 {
    return Err(format!("Не удалось загрузить update.json (HTTP {m_status})."));
  }
  let (s_status, sig_bytes) = fetch_bounded_https(&sig_url, MAX_SIG_BYTES, None).await?;
  if s_status != 200 {
    return Err("Подпись обновления (update.json.sig) отсутствует.".to_string());
  }

  let manifest = verify_and_parse_manifest_with_keys(
    &json_bytes,
    &sig_bytes,
    env!("CARGO_PKG_VERSION"),
    PLATFORM_DESKTOP,
    &PRIMARY_PUBLIC_KEY,
    &BACKUP_PUBLIC_KEY,
  )?;

  if manifest_tag(&manifest) != tag {
    return Err("Тег в подписанном update.json не совпадает с запрошенным.".to_string());
  }

  let asset_entry = manifest
    .assets
    .get(&asset_name)
    .ok_or_else(|| format!("Файл {asset_name} не указан в подписанном update.json."))?;
  let expected_hash = asset_entry.sha256.trim().to_ascii_lowercase();
  if expected_hash.len() != 64 || !expected_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
    return Err("Некорректный SHA-256 в подписанном update.json.".to_string());
  }

  let asset_url = format!("{GITHUB_DOWNLOAD_BASE}/{tag}/{asset_name}");
  let mut resp = get_direct_or_proxy(&DL_DIRECT_CLIENT, &DL_PROXY_CLIENT, &asset_url, None).await?;
  if !resp.status().is_success() {
    return Err(format!(
      "Не удалось скачать обновление (HTTP {}).",
      resp.status().as_u16()
    ));
  }
  if resp.url().scheme() != "https" {
    return Err("Обновление отклонено: незащищённое соединение.".to_string());
  }

  let total = resp.content_length().unwrap_or(asset_entry.size);
  if total > MAX_UPDATE_BYTES {
    return Err("Файл обновления превышает допустимый размер.".to_string());
  }

  let update_dir = std::env::temp_dir().join(format!("spidergram-update-{tag}"));
  fs::create_dir_all(&update_dir)
    .map_err(|e| format!("Не удалось создать временную папку: {e}"))?;
  let part_path = update_dir.join(format!("{asset_name}.part"));
  let final_path = update_dir.join(&asset_name);

  let mut file =
    File::create(&part_path).map_err(|e| format!("Не удалось создать файл обновления: {e}"))?;
  let mut hasher = DigestContext::new(&SHA256);
  let mut downloaded: u64 = 0;
  let mut last_emit = Instant::now();

  emit_progress(&app, "downloading", 0, total);

  while let Some(chunk) = resp
    .chunk()
    .await
    .map_err(|e| format!("Ошибка загрузки обновления: {e}"))?
  {
    downloaded = downloaded.saturating_add(chunk.len() as u64);
    if downloaded > MAX_UPDATE_BYTES {
      drop(file);
      let _ = fs::remove_file(&part_path);
      return Err("Файл обновления превысил лимит размера.".to_string());
    }
    file
      .write_all(&chunk)
      .map_err(|e| format!("Ошибка записи на диск: {e}"))?;
    hasher.update(&chunk);

    if last_emit.elapsed() >= Duration::from_millis(150) {
      emit_progress(&app, "downloading", downloaded, total);
      last_emit = Instant::now();
    }
  }

  file
    .flush()
    .map_err(|e| format!("Ошибка сохранения файла: {e}"))?;
  drop(file);

  emit_progress(&app, "verifying", downloaded, total.max(downloaded));

  let actual_hash = to_hex_lower(hasher.finish().as_ref());
  if verify_slices_are_equal(actual_hash.as_bytes(), expected_hash.as_bytes()).is_err() {
    let _ = fs::remove_file(&part_path);
    return Err("Контрольная сумма SHA-256 не совпала. Установка отменена.".to_string());
  }

  if final_path.exists() {
    let _ = fs::remove_file(&final_path);
  }
  fs::rename(&part_path, &final_path)
    .map_err(|e| format!("Не удалось подготовить файл обновления: {e}"))?;

  emit_progress(&app, "installing", downloaded, total.max(downloaded));

  launch_windows_updater(&update_dir, &final_path, &current_exe, &asset_name)?;

  emit_progress(&app, "restarting", downloaded, total.max(downloaded));

  let app_clone = app.clone();
  std::thread::spawn(move || {
    std::thread::sleep(Duration::from_millis(200));
    app_clone.exit(0);
  });

  Ok(())
}

#[cfg(target_os = "windows")]
fn launch_windows_updater(
  update_dir: &Path,
  downloaded_exe: &Path,
  current_exe: &Path,
  asset_name: &str,
) -> Result<(), String> {
  use std::os::windows::process::CommandExt;
  use std::process::Command;

  const CREATE_NO_WINDOW: u32 = 0x0800_0000;

  let script_path: PathBuf = update_dir.join("apply_update.cmd");
  let is_installer = asset_name == "Spidergram-Setup.exe";

  // Script uses strictly ASCII instructions and reads paths from Unicode env vars
  // so spaces and Cyrillic user profile directories work safely without injection.
  let script = if is_installer {
    concat!(
      "@echo off\r\n",
      "setlocal\r\n",
      "set /a tries=0\r\n",
      ":wait_exit\r\n",
      "tasklist /FI \"PID eq %SPIDER_PID%\" /NH 2>nul | find \"%SPIDER_PID%\" >nul\r\n",
      "if errorlevel 1 goto do_update\r\n",
      "set /a tries+=1\r\n",
      "if %tries% GEQ 20 goto do_update\r\n",
      "ping -n 2 127.0.0.1 >nul\r\n",
      "goto wait_exit\r\n",
      ":do_update\r\n",
      "start /WAIT \"\" \"%SPIDER_SRC%\" /S\r\n",
      "if errorlevel 1 (\r\n",
      "  start \"\" \"%SPIDER_SRC%\"\r\n",
      "  goto done\r\n",
      ")\r\n",
      "if exist \"%SPIDER_DST%\" start \"\" \"%SPIDER_DST%\"\r\n",
      "del /F /Q \"%SPIDER_SRC%\" >nul 2>&1\r\n",
      ":done\r\n",
      "del /F /Q \"%~f0\" >nul 2>&1\r\n"
    )
  } else {
    concat!(
      "@echo off\r\n",
      "setlocal\r\n",
      "set /a tries=0\r\n",
      ":wait_exit\r\n",
      "tasklist /FI \"PID eq %SPIDER_PID%\" /NH 2>nul | find \"%SPIDER_PID%\" >nul\r\n",
      "if errorlevel 1 goto do_update\r\n",
      "set /a tries+=1\r\n",
      "if %tries% GEQ 20 goto do_update\r\n",
      "ping -n 2 127.0.0.1 >nul\r\n",
      "goto wait_exit\r\n",
      ":do_update\r\n",
      "set /a copy_tries=0\r\n",
      ":try_copy\r\n",
      "copy /Y \"%SPIDER_SRC%\" \"%SPIDER_DST%\" >nul 2>&1\r\n",
      "if not errorlevel 1 goto launch\r\n",
      "set /a copy_tries+=1\r\n",
      "if %copy_tries% GEQ 15 goto fallback_run\r\n",
      "ping -n 2 127.0.0.1 >nul\r\n",
      "goto try_copy\r\n",
      ":launch\r\n",
      "start \"\" \"%SPIDER_DST%\"\r\n",
      "del /F /Q \"%SPIDER_SRC%\" >nul 2>&1\r\n",
      "goto done\r\n",
      ":fallback_run\r\n",
      "start \"\" \"%SPIDER_SRC%\"\r\n",
      ":done\r\n",
      "del /F /Q \"%~f0\" >nul 2>&1\r\n"
    )
  };

  fs::write(&script_path, script)
    .map_err(|e| format!("Не удалось записать скрипт обновления: {e}"))?;

  Command::new("cmd.exe")
    .args(["/C", script_path.to_string_lossy().as_ref()])
    .env("SPIDER_SRC", downloaded_exe)
    .env("SPIDER_DST", current_exe)
    .env("SPIDER_PID", std::process::id().to_string())
    .creation_flags(CREATE_NO_WINDOW)
    .spawn()
    .map_err(|e| format!("Не удалось запустить установщик обновления: {e}"))?;

  Ok(())
}

#[cfg(not(target_os = "windows"))]
fn launch_windows_updater(
  _update_dir: &Path,
  _downloaded_exe: &Path,
  _current_exe: &Path,
  _asset_name: &str,
) -> Result<(), String> {
  Err("Not supported on this platform".to_string())
}

#[cfg(test)]
mod tests {
  use super::*;
  use ring::signature::Ed25519KeyPair;

  fn hex32(h: &str) -> [u8; 32] {
    let v = parse_hex_bytes(h, 32).expect("32-byte hex");
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    out
  }

  #[test]
  fn ring_sha256_nist_vectors() {
    let h_empty = to_hex_lower(DigestContext::new(&SHA256).finish().as_ref());
    assert_eq!(
      h_empty,
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    let mut h_abc = DigestContext::new(&SHA256);
    h_abc.update(b"abc");
    assert_eq!(
      to_hex_lower(h_abc.finish().as_ref()),
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
  }

  #[test]
  fn verifies_java_signed_golden_vectors_and_rejects_invalid_cases() {
    // Golden vector signed by Android SpiderUpdateVerify (Bouncy Castle Ed25519).
    let primary_pub = hex32("79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664");
    let backup_pub = hex32("3c3ed146bdb4bfdef9678ce75be949e24597bd44afb34271843359013c455379");
    let desktop_json = br#"{"version":"0.2.0","assets":{"Spidergram-Setup.exe":{"sha256":"1111111111111111111111111111111111111111111111111111111111111111"}}}"#;
    let primary_sig_b64 = b"91tCDNtbzidGDHv2UpEGLsJiXlB/nSdAwCSes7qdkAv5ChUxHeoOujv5cEcf4JOEzSH46vcb/ePymFsmHy/RDA==";
    let backup_sig_b64 = b"xtZP6k/zqGx5bdnqqRu/5msXQqQE1+CKGdI91zqKJ1NrCKyiRZLVo9Tb9JqopWoKro2tpTcrUH2OSX/VkaOjCg==";

    // Primary and backup keys both verify cleanly
    assert!(verify_update_signature_with_keys(
      desktop_json,
      primary_sig_b64,
      "desktop",
      &primary_pub,
      &backup_pub
    ));
    assert!(verify_update_signature_with_keys(
      desktop_json,
      backup_sig_b64,
      "desktop",
      &primary_pub,
      &backup_pub
    ));

    // Embedded release keys are configured and match exact hex, while rejecting foreign/empty/bad signatures
    assert!(has_configured_keys());
    assert_eq!(
      to_hex_lower(&PRIMARY_PUBLIC_KEY),
      "c1c5e87fae8e1f1f9bf615dd515648ad683e0d4aca9f59f3c18089450d6f2ae2"
    );
    assert_eq!(
      to_hex_lower(&BACKUP_PUBLIC_KEY),
      "36652680195e85338a8b8bffc258949b3c37942c6b3d4b62006c07d418fb964d"
    );
    assert!(!verify_update_signature(desktop_json, primary_sig_b64, "desktop"));
    assert!(!verify_update_signature(desktop_json, b"", "desktop"));
    assert!(!verify_update_signature(desktop_json, b"bad", "desktop"));

    // Explicit all-zero keys still fail closed
    assert!(!verify_update_signature_with_keys(
      desktop_json,
      primary_sig_b64,
      "desktop",
      &[0u8; 32],
      &[0u8; 32]
    ));

    // Missing/empty/garbage signature rejected
    assert!(!verify_update_signature_with_keys(desktop_json, b"", "desktop", &primary_pub, &backup_pub));
    assert!(!verify_update_signature_with_keys(desktop_json, b"bad", "desktop", &primary_pub, &backup_pub));

    // Wrong platform ("android" vs "desktop") rejected
    assert!(!verify_update_signature_with_keys(
      desktop_json,
      primary_sig_b64,
      "android",
      &primary_pub,
      &backup_pub
    ));

    // Tampered manifest rejected
    let mut tampered = desktop_json.to_vec();
    tampered.push(b' ');
    assert!(!verify_update_signature_with_keys(
      &tampered,
      primary_sig_b64,
      "desktop",
      &primary_pub,
      &backup_pub
    ));

    // Foreign key rejected
    let foreign_kp = Ed25519KeyPair::from_seed_unchecked(&[0x55u8; 32]).expect("foreign key");
    let foreign_payload = build_signing_payload("desktop", desktop_json).unwrap();
    let foreign_sig = foreign_kp.sign(&foreign_payload);
    assert!(!verify_update_signature_with_keys(
      desktop_json,
      foreign_sig.as_ref(),
      "desktop",
      &primary_pub,
      &backup_pub
    ));

    // Version check: strictly newer accepted, equal or older rejected
    assert!(verify_and_parse_manifest_with_keys(
      desktop_json,
      primary_sig_b64,
      "0.1.0",
      "desktop",
      &primary_pub,
      &backup_pub
    ).is_ok());
    assert!(verify_and_parse_manifest_with_keys(
      desktop_json,
      primary_sig_b64,
      "0.2.0",
      "desktop",
      &primary_pub,
      &backup_pub
    ).is_err());
    assert!(verify_and_parse_manifest_with_keys(
      desktop_json,
      primary_sig_b64,
      "0.3.0",
      "desktop",
      &primary_pub,
      &backup_pub
    ).is_err());
  }

  #[test]
  fn validates_tags_assets_and_semver() {
    assert!(is_valid_tag("v0.2.0"));
    assert!(is_valid_tag("v1.2.3-beta.1"));
    assert!(!is_valid_tag("0.2.0"));
    assert!(!is_valid_tag("v0.2.0/../evil"));
    assert!(is_allowed_asset("Spidergram-Setup.exe"));
    assert!(is_allowed_asset("Spidergram-portable.exe"));
    assert!(!is_allowed_asset("evil.exe"));
    assert!(is_strictly_newer_version("0.1.0", "0.2.0"));
    assert!(is_strictly_newer_version("0.2.0-beta.1", "0.2.0"));
    assert!(!is_strictly_newer_version("0.2.0", "0.2.0"));
    assert!(!is_strictly_newer_version("0.2.0", "0.1.9"));
  }
}
