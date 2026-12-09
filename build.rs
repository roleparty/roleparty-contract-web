use std::error::Error;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn Error>> {
    unsafe { std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path()?) };
    let proto = PathBuf::from("proto");
    tonic_prost_build::configure()
        .compile_protos(&[proto.join("roleparty/security/v1/security.proto")], &[proto, protoc_bin_vendored::include_path()?])?;
    Ok(())
}
