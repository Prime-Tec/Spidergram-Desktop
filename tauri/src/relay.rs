use std::sync::LazyLock;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::Serialize;
use url::Url;

#[cfg(not(feature = "testlab"))]
const RELAY: (&str, &str, Option<u16>, &str) =
  ("https", "functions.yandexcloud.net", None, "/d4e91natrhc78fg4tu0p");
/// The mailbox server of the test bench (e2e/server.py of the Android repository).
#[cfg(feature = "testlab")]
const RELAY: (&str, &str, Option<u16>, &str) = ("http", "127.0.0.1", Some(8099), "/");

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
#[serde(rename_all = "camelCase")]
pub struct RelayHttpResult {
  pub status: u16,
  pub body: String,
  pub date_unix: Option<i64>,
}

/// Parses RFC 7231 IMF-fixdate ("Sun, 27 Dec 2026 18:10:00 GMT") into Unix seconds.
fn parse_http_date_unix(raw: &str) -> Option<i64> {
  let s = raw.trim();
  let rest = s.split_once(',')?.1.trim();
  let parts: Vec<&str> = rest.split_whitespace().collect();
  if parts.len() < 5 {
    return None;
  }
  let day: i64 = parts[0].parse().ok()?;
  let month: i64 = match parts[1] {
    "Jan" => 1, "Feb" => 2, "Mar" => 3, "Apr" => 4,
    "May" => 5, "Jun" => 6, "Jul" => 7, "Aug" => 8,
    "Sep" => 9, "Oct" => 10, "Nov" => 11, "Dec" => 12,
    _ => return None,
  };
  let year: i64 = parts[2].parse().ok()?;
  let hms: Vec<&str> = parts[3].split(':').collect();
  if hms.len() != 3 {
    return None;
  }
  let hour: i64 = hms[0].parse().ok()?;
  let min: i64 = hms[1].parse().ok()?;
  let sec: i64 = hms[2].parse().ok()?;
  if !(1..=31).contains(&day) || year < 1970 || hour > 23 || min > 59 || sec > 60 {
    return None;
  }
  // Howard Hinnant civil-from-days inverse (UTC days since 1970-01-01)
  let y = year - if month <= 2 { 1 } else { 0 };
  let era = if y >= 0 { y } else { y - 399 } / 400;
  let yoe = y - era * 400;
  let m_adj = if month > 2 { month - 3 } else { month + 9 };
  let doy = (153 * m_adj + 2) / 5 + day - 1;
  let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  let days = era * 146097 + doe - 719468;
  Some(days * 86400 + hour * 3600 + min * 60 + sec.min(59))
}

fn validate_relay_url(raw: &str) -> Result<Url, String> {
  let url = Url::parse(raw).map_err(|e| format!("bad url: {e}"))?;
  let (scheme, host, port, path) = RELAY;
  if url.scheme() != scheme {
    return Err(format!("{scheme} required"));
  }
  if url.host_str() == Some(host) && url.path() == path && (port.is_none() || url.port() == port) {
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
  let date_unix = resp
    .headers()
    .get("date")
    .and_then(|v| v.to_str().ok())
    .and_then(parse_http_date_unix);
  let body = resp.text().await.map_err(|e| format!("read body: {e}"))?;
  Ok(RelayHttpResult { status, body, date_unix })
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

#[cfg(test)]
mod tests {
  use super::validate_relay_url;

  const REAL: &str = "https://functions.yandexcloud.net/d4e91natrhc78fg4tu0p";
  const BENCH: &str = "http://127.0.0.1:8099/";

  #[test]
  fn only_its_own_server() {
    let lab = cfg!(feature = "testlab");
    assert_eq!(validate_relay_url(REAL).is_ok(), !lab);
    assert_eq!(validate_relay_url(BENCH).is_ok(), lab);
    assert_eq!(validate_relay_url("http://127.0.0.1:8099/?op=get&o=00&n=0").is_ok(), lab);
    for bad in ["http://127.0.0.1:8098/", "http://127.0.0.1/", "http://functions.yandexcloud.net/d4e91natrhc78fg4tu0p", "https://example.org/"] {
      assert!(validate_relay_url(bad).is_err(), "{bad}");
    }
  }
}
