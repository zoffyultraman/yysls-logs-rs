fn main() {
    println!("cargo:rerun-if-changed=../../resources/assets/uploader.ico");
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../../resources/assets/uploader.ico");
        res.set("ProductName", "YyslsLogs Uploader");
        res.set("FileDescription", "YyslsLogs Offline Battle Log Uploader");
        if let Err(e) = res.compile() {
            println!("cargo:warning=winresource compile failed: {e}");
        }
    }
}
