fn main() {
    #[cfg(feature = "mail-grpc")]
    {
        let schema = "proto/xmsg/messaging/v1/messaging.proto";
        println!("cargo:rerun-if-changed={schema}");
        let link = "proto/xmsg/federation/v1/link.proto";
        println!("cargo:rerun-if-changed={link}");
        tonic_prost_build::configure()
            .compile_protos(&[schema, link], &["proto"])
            .expect("generate the staged messaging service with protoc");
    }
}
