fn main() {
    let schema = "../xmsg/history/v1/history.proto";
    let directory = "../xmsg/directory/v1/directory.proto";
    println!("cargo:rerun-if-changed={directory}");
    println!("cargo:rerun-if-changed={schema}");
    tonic_prost_build::configure()
        .build_client(false)
        .compile_protos(&[schema, directory], &[".."])
        .unwrap();
}
