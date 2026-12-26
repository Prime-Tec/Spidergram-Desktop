use tauri::WebviewWindow;

/// Enforces SpiderNoCopy screenshot protection on Windows using SetWindowDisplayAffinity.
#[tauri::command]
pub fn spider_set_screen_protection(window: WebviewWindow, enabled: bool) -> Result<(), String> {
  #[cfg(target_os = "windows")]
  {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
      SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_NONE,
    };

    let hwnd = window.hwnd().map_err(|e| format!("hwnd failed: {e}"))?;
    let affinity = if enabled {
      WDA_EXCLUDEFROMCAPTURE
    } else {
      WDA_NONE
    };
    let ok = unsafe { SetWindowDisplayAffinity(hwnd.0 as _, affinity) };
    if ok == 0 {
      return Err("SetWindowDisplayAffinity failed".to_string());
    }
    Ok(())
  }
  #[cfg(not(target_os = "windows"))]
  {
    let _ = (window, enabled);
    Ok(())
  }
}
