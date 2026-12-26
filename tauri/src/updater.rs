use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;
use tauri::{AppHandle, Emitter};

use crate::relay::RelayHttpResult;

const GITHUB_RELEASES_URL: &str =
  "https://api.github.com/repos/Prime-Tec/Spidergram-Desktop/releases/latest";
const GITHUB_DOWNLOAD_BASE: &str =
  "https://github.com/Prime-Tec/Spidergram-Desktop/releases/download";
const MAX_UPDATE_BYTES: u64 = 250 * 1024 * 1024;
const ALLOWED_ASSETS: [&str; 2] = ["Spidergram-Setup.exe", "Spidergram-portable.exe"];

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

fn parse_expected_sha256(sums_text: &str, asset_name: &str) -> Option<String> {
  for line in sums_text.lines() {
    let trimmed = line.trim();
    if trimmed.is_empty() {
      continue;
    }
    let mut parts = trimmed.split_whitespace();
    let Some(hash) = parts.next() else {
      continue;
    };
    let Some(name) = parts.next() else {
      continue;
    };
    let clean_name = name.trim_start_matches('*');
    if clean_name == asset_name
      && hash.len() == 64
      && hash.bytes().all(|b| b.is_ascii_hexdigit())
    {
      return Some(hash.to_ascii_lowercase());
    }
  }
  None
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

#[tauri::command]
pub async fn spider_check_update() -> Result<RelayHttpResult, String> {
  let resp = get_direct_or_proxy(
    &API_DIRECT_CLIENT,
    &API_PROXY_CLIENT,
    GITHUB_RELEASES_URL,
    Some("application/vnd.github+json"),
  )
  .await?;
  let status = resp.status().as_u16();
  let body = resp.text().await.map_err(|e| format!("read body: {e}"))?;
  Ok(RelayHttpResult { status, body })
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

  let sums_url = format!("{GITHUB_DOWNLOAD_BASE}/{tag}/SHA256SUMS.txt");
  let sums_resp = get_direct_or_proxy(&API_DIRECT_CLIENT, &API_PROXY_CLIENT, &sums_url, None).await?;
  if !sums_resp.status().is_success() {
    return Err(format!(
      "Не удалось загрузить SHA256SUMS.txt (HTTP {}).",
      sums_resp.status().as_u16()
    ));
  }
  let sums_text = sums_resp
    .text()
    .await
    .map_err(|e| format!("Ошибка чтения SHA256SUMS.txt: {e}"))?;
  let expected_hash = parse_expected_sha256(&sums_text, &asset_name)
    .ok_or_else(|| format!("Файл {asset_name} не найден в SHA256SUMS.txt."))?;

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

  let total = resp.content_length().unwrap_or(0);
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
  let mut hasher = Sha256::new();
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

  let actual_hash = hasher.finalize_hex();
  if !constant_time_eq(actual_hash.as_bytes(), expected_hash.as_bytes()) {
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

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
  if a.len() != b.len() {
    return false;
  }
  let mut diff = 0u8;
  for (&x, &y) in a.iter().zip(b.iter()) {
    diff |= x ^ y;
  }
  diff == 0
}

// ---- Minimal zero-dependency FIPS 180-4 SHA-256 for streaming installer verification ----

struct Sha256 {
  state: [u32; 8],
  buf: [u8; 64],
  buf_len: usize,
  total_len: u64,
}

const K: [u32; 64] = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Sha256 {
  fn new() -> Self {
    Self {
      state: [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
      ],
      buf: [0u8; 64],
      buf_len: 0,
      total_len: 0,
    }
  }

  fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
      w[i] = u32::from_be_bytes([
        block[i * 4],
        block[i * 4 + 1],
        block[i * 4 + 2],
        block[i * 4 + 3],
      ]);
    }
    for i in 16..64 {
      let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
      let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16]
        .wrapping_add(s0)
        .wrapping_add(w[i - 7])
        .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
      let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
      let ch = (e & f) ^ ((!e) & g);
      let t1 = h
        .wrapping_add(s1)
        .wrapping_add(ch)
        .wrapping_add(K[i])
        .wrapping_add(w[i]);
      let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
      let maj = (a & b) ^ (a & c) ^ (b & c);
      let t2 = s0.wrapping_add(maj);

      h = g;
      g = f;
      f = e;
      e = d.wrapping_add(t1);
      d = c;
      c = b;
      b = a;
      a = t1.wrapping_add(t2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
  }

  fn update(&mut self, mut data: &[u8]) {
    self.total_len = self.total_len.wrapping_add(data.len() as u64);
    if self.buf_len > 0 {
      let need = 64 - self.buf_len;
      let take = need.min(data.len());
      self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
      self.buf_len += take;
      data = &data[take..];
      if self.buf_len == 64 {
        let block = self.buf;
        Self::compress(&mut self.state, &block);
        self.buf_len = 0;
      }
    }
    while data.len() >= 64 {
      let mut block = [0u8; 64];
      block.copy_from_slice(&data[..64]);
      Self::compress(&mut self.state, &block);
      data = &data[64..];
    }
    if !data.is_empty() {
      self.buf[..data.len()].copy_from_slice(data);
      self.buf_len = data.len();
    }
  }

  fn finalize_hex(mut self) -> String {
    let bit_len = self.total_len.wrapping_mul(8);
    self.update(&[0x80]);
    let pad_zeros = if self.buf_len <= 56 {
      56 - self.buf_len
    } else {
      64 - self.buf_len + 56
    };
    let zeros = [0u8; 64];
    let mut left = pad_zeros;
    while left > 0 {
      let n = left.min(64);
      self.update(&zeros[..n]);
      left -= n;
    }
    self.update(&bit_len.to_be_bytes());

    let mut out = String::with_capacity(64);
    for word in self.state {
      use std::fmt::Write as _;
      let _ = write!(out, "{word:08x}");
    }
    out
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn sha256_nist_vectors() {
    let h_empty = Sha256::new().finalize_hex();
    assert_eq!(
      h_empty,
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    let mut h_abc = Sha256::new();
    h_abc.update(b"abc");
    assert_eq!(
      h_abc.finalize_hex(),
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    let mut h_long = Sha256::new();
    h_long.update(b"abcdbcdecdefdefgefghfghighijhijk");
    h_long.update(b"ijkljklmklmnlmnomnopnopq");
    assert_eq!(
      h_long.finalize_hex(),
      "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
  }

  #[test]
  fn parses_sha256sums() {
    let sums = "6c4683208e87705800c361ab4a0176c1973ba56e692d62a95e9bfbdd5d596c69  Spidergram-Setup.exe\r\n17ffbd50fd0a0c8d4b8b30b885bcb423eeee2e104e4ab4dc62d1f4695adb8908  Spidergram-portable.exe\r\n";
    assert_eq!(
      parse_expected_sha256(sums, "Spidergram-Setup.exe").as_deref(),
      Some("6c4683208e87705800c361ab4a0176c1973ba56e692d62a95e9bfbdd5d596c69")
    );
    assert_eq!(
      parse_expected_sha256(sums, "Spidergram-portable.exe").as_deref(),
      Some("17ffbd50fd0a0c8d4b8b30b885bcb423eeee2e104e4ab4dc62d1f4695adb8908")
    );
    assert_eq!(parse_expected_sha256(sums, "other.exe"), None);
  }

  #[test]
  fn validates_tags_and_assets() {
    assert!(is_valid_tag("v0.1.0"));
    assert!(is_valid_tag("v1.2.3-beta.1"));
    assert!(!is_valid_tag("0.1.0"));
    assert!(!is_valid_tag("v0.1.0/../evil"));
    assert!(is_allowed_asset("Spidergram-Setup.exe"));
    assert!(is_allowed_asset("Spidergram-portable.exe"));
    assert!(!is_allowed_asset("evil.exe"));
  }
}
