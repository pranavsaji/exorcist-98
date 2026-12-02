fn main() {
    println!("cargo:rerun-if-changed=vendor/xxhash/xxhash.c");
    println!("cargo:rerun-if-env-changed=XXH_NO_SIMD");

    let mut build = cc::Build::new();
    build.file("vendor/xxhash/xxhash.c").include("vendor/xxhash").opt_level(3);
    if std::env::var("XXH_NO_SIMD").is_ok() {
        build.define("XXH_VECTOR", "0");
    }
    build.compile("xxhash");
}
