fn main() {
    println!("cargo:rerun-if-changed=../../resources/assets/collector.ico");
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../../resources/assets/collector.ico");
        res.set("ProductName", "YyslsLogs (Rust + GPUI)");
        res.set("FileDescription", "YyslsLogs Combat Overlay & Analytics");
        if let Err(e) = res.compile() {
            println!("cargo:warning=winresource compile failed: {e}");
        }
    }
}
