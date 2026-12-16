fn main() {
    #[cfg(feature = "mail-grpc")]
    {
        let schema = "proto/xmsg/messaging/v1/messaging.proto";
        println!("cargo:rerun-if-changed={schema}");
        tonic_prost_build::configure()
            .compile_protos(&[schema], &["proto"])
            .expect("generate the staged messaging service with protoc");
    }
}
