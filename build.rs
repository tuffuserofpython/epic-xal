fn main() {
    println!("cargo:rerun-if-changed=generated/mix.rs");
    println!("cargo:rerun-if-changed=talon_sdk.js");
}
