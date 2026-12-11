use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    std::env::set_var("PROTOC", protoc);

    // Same contract the core compiles in t3rnel-runtime/build.rs; the proto lives
    // in this repository at proto/.
    let proto = PathBuf::from("../../../proto/t3rnel/plugin/v1/plugin.proto");
    let proto_root = PathBuf::from("../../../proto");
    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(&[proto], &[proto_root])?;
    println!("cargo:rerun-if-changed=../../../proto/t3rnel/plugin/v1/plugin.proto");
    Ok(())
}
