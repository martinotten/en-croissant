fn main() {
    println!("cargo:rerun-if-env-changed=EC_GPUI_CHANNEL");
    println!("cargo:rustc-check-cfg=cfg(gpui_channel_preview)");
    println!("cargo:rustc-check-cfg=cfg(gpui_channel_stable)");
    let raw = std::env::var("EC_GPUI_CHANNEL").unwrap_or_default();
    let channel = raw.trim().to_ascii_lowercase();
    match channel.as_str() {
        "" | "preview" => println!("cargo:rustc-cfg=gpui_channel_preview"),
        "stable" => println!("cargo:rustc-cfg=gpui_channel_stable"),
        other => panic!("unsupported EC_GPUI_CHANNEL {other:?}; expected `preview` or `stable`"),
    }
}
