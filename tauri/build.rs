fn main() {
  tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
    tauri_build::AppManifest::new().commands(&[
      "mark_title_bar_overlay",
      "set_notifications_count",
      "set_window_title",
      "open_new_window_cmd",
      "save_current_url",
      "set_menu_translations",
      "take_pending_deep_links",
      "spider_store_load",
      "spider_store_save",
      "spider_store_remove",
      "spider_relay_post",
      "spider_relay_put_bytes",
      "spider_relay_get_bytes",
      "spider_updater_info",
      "spider_check_update",
      "spider_install_update",
      "spider_set_screen_protection",
    ]),
  ))
  .expect("Failed to build Tauri application")
}
