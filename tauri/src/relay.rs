use std::sync::LazyLock;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::Serialize;
use url::Url;

const RELAY_HOST: &str = "functions.yandexcloud.net";
const RELAY_PATH: &str = "/d4e91natrhc78fg4tu0p";
const GITHUB_RELEASES_URL: &str =
  "https://api.github.com/repos/Prime-Tec/Spidergram-Desktop/releases/latest";

static DIRECT_CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
  reqwest::Client::builder()
    .no_proxy()
    .connect_timeout(Duration::from_secs(10))
    .timeout(Duration::from_secs(30))
    .user_agent("Spidergram-Desktop")
    .build()
    .expect("direct reqwest client")
});

static PROXY_CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
  reqwest::Client::builder()
    .connect_timeout(Duration::from_secs(12))
    .timeout(Duration::from_secs(35))
    .user_agent("Spidergram-Desktop")
    .build()
    .expect("proxy reqwest client")
});

#[derive(Serialize)]
pub struct RelayHttpResult {
  pub status: u16,
  pub body: String,
}

fn validate_relay_url(raw: &str) -> Result<Url, String> {
  let url = Url::parse(raw).map_err(|e| format!("bad url: {e}"))?;
  if url.scheme() != "https" {
    return Err("https required".to_string());
  }
  let host = url.host_str().unwrap_or("");
  if host == RELAY_HOST && url.path() == RELAY_PATH {
    return Ok(url);
  }
  Err("disallowed relay url".to_string())
}

async fn send_direct_or_proxy(
  build: impl Fn(&reqwest::Client) -> reqwest::RequestBuilder,
) -> Result<reqwest::Response, String> {
  match build(&DIRECT_CLIENT).send().await {
    Ok(resp) => Ok(resp),
    Err(direct_err) => build(&PROXY_CLIENT)
      .send()
      .await
      .map_err(|proxy_err| format!("direct: {direct_err}; proxy: {proxy_err}")),
  }
}

#[tauri::command]
pub async fn spider_relay_post(url: String, body_json: String) -> Result<RelayHttpResult, String> {
  let parsed = validate_relay_url(&url)?;
  let resp = send_direct_or_proxy(|client| {
    client
      .post(parsed.clone())
      .header("Content-Type", "application/json")
      .body(body_json.clone())
  })
  .await?;
  let status = resp.status().as_u16();
  let body = resp.text().await.map_err(|e| format!("read body: {e}"))?;
  Ok(RelayHttpResult { status, body })
}

/// Uploads one attachment chunk (<= 2 MiB) via POST ?op=put&o=<32hex>&n=<chunk>.
#[tauri::command]
pub async fn spider_relay_put_bytes(url: String, data_b64: String) -> Result<u16, String> {
  let parsed = validate_relay_url(&url)?;
  let bytes = BASE64
    .decode(data_b64.as_bytes())
    .map_err(|e| format!("base64 decode: {e}"))?;
  let resp = send_direct_or_proxy(|client| {
    client
      .post(parsed.clone())
      .header("Content-Type", "application/octet-stream")
      .body(bytes.clone())
  })
  .await?;
  Ok(resp.status().as_u16())
}

/// Downloads one attachment chunk via POST ?op=get&o=<32hex>&n=<chunk>.
#[tauri::command]
pub async fn spider_relay_get_bytes(url: String) -> Result<String, String> {
  let parsed = validate_relay_url(&url)?;
  let resp = send_direct_or_proxy(|client| client.post(parsed.clone())).await?;
  if !resp.status().is_success() {
    return Err(format!("http {}", resp.status().as_u16()));
  }
  let bytes = resp.bytes().await.map_err(|e| format!("read bytes: {e}"))?;
  Ok(BASE64.encode(&bytes))
}

#[tauri::command]
pub async fn spider_check_update() -> Result<RelayHttpResult, String> {
  let resp = PROXY_CLIENT
    .get(GITHUB_RELEASES_URL)
    .header("Accept", "application/vnd.github+json")
    .send()
    .await
    .map_err(|e| format!("github update check failed: {e}"))?;
  let status = resp.status().as_u16();
  let body = resp.text().await.map_err(|e| format!("read body: {e}"))?;
  Ok(RelayHttpResult { status, body })
}
