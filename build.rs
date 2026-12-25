fn main() {
    #[cfg(feature = "read-grpc")]
    {
        let schemas = [
            "proto/xmsg/history/v1/history.proto",
            "proto/xmsg/directory/v1/directory.proto",
            "proto/xmsg/attention/v1/attention.proto",
            "proto/xmsg/observe/v1/observe.proto",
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
        println!("cargo:rerun-if-changed=proto/xmsg/sessions/v1");
        tonic_prost_build::configure()
            .extern_path(".xmsg.sessions.v1", "crate::session_reads::wire")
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
    #[cfg(feature = "mc-contracts")]
    {
        let schemas = [
            "proto/xmsg/sessions/v1/session.proto",
            "proto/xmsg/sessions/v1/control.proto",
            "proto/xmsg/sessions/v1/decision_history.proto",
            "proto/xmsg/sessions/v1/requests.proto",
        ];
        for schema in schemas {
            println!("cargo:rerun-if-changed={schema}");
        }
        println!("cargo:rerun-if-changed=proto/xmsg/sessions/v1/session.proto");
        tonic_prost_build::configure()
            .build_client(true)
            .extern_path(".xmsg.sessions.v1", "crate::session_reads::wire")
            .compile_protos(&schemas, &["proto"])
            .expect("generate staged Sessions server traits");
    }
}
