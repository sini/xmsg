fn main() {
    #[cfg(feature = "read-grpc")]
    {
        let schemas = [
            "proto/xmsg/history/v1/history.proto",
            "proto/xmsg/directory/v1/directory.proto",
        ];
        for schema in schemas {
            println!("cargo:rerun-if-changed={schema}");
        }
        tonic_prost_build::configure()
            .build_client(false)
            .compile_protos(&schemas, &["proto"])
            .expect("generate staged collector services");
    }
    #[cfg(feature = "mail-grpc")]
    {
        let schema = "proto/xmsg/messaging/v1/messaging.proto";
        println!("cargo:rerun-if-changed={schema}");
        let link = "proto/xmsg/federation/v1/link.proto";
        println!("cargo:rerun-if-changed={link}");
        tonic_prost_build::configure()
            .compile_protos(&[schema, link], &["proto"])
            .expect("generate the staged messaging service with protoc");
        let teams = "proto/xmsg/teams/v1/teams.proto";
        println!("cargo:rerun-if-changed={teams}");
        tonic_prost_build::configure()
            .extern_path(".xmsg.sessions.v1", "crate::session_reads::wire")
            .extern_path(".xmsg.teams.v1", "crate::teams::v1")
            .compile_protos(&[teams], &["proto"])
            .expect("generate the staged Teams service");
    }
}
