// Freestanding agent: no libc, no crt objects, no imports (matches native/speed/CMakeLists.txt).
fn main() {
    for a in [
        "-nostdlib",
        "-Wl,--as-needed",
        "-Wl,--no-undefined",
        // Bind the agent's own symbols locally: no PLT/JMPREL, which the controller rejects.
        "-Wl,-Bsymbolic",
        "-Wl,--hash-style=both",
        "-Wl,-z,max-page-size=16384",
        "-Wl,-z,common-page-size=16384",
    ] {
        println!("cargo:rustc-cdylib-link-arg={a}");
    }
}
