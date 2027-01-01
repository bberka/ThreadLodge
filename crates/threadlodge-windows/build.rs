fn main() {
    #[cfg(windows)]
    {
        if std::path::Path::new("../../assets/icon.ico").exists() {
            let mut res = winresource::WindowsResource::new();
            res.set_icon("../../assets/icon.ico");
            res.set("ProductName", "ThreadLodge");
            res.set("FileDescription", "ThreadLodge process rule manager");
            if let Err(e) = res.compile() {
                println!("cargo:warning=Failed to embed Windows icon resource: {e}");
            }
        }
    }
}
