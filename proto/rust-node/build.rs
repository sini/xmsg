fn main() {
    let schema = "../xmsg/history/v1/history.proto";
    println!("cargo:rerun-if-changed={schema}");
    tonic_prost_build::configure()
        .build_client(false)
        .compile_protos(&[schema], &[".."])
        .unwrap();
}
