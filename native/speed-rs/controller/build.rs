fn main() {
    println!("cargo:rustc-link-arg-bins=-Wl,-z,max-page-size=16384");
}
