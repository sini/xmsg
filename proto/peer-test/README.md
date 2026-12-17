# Independent Messaging and History proof

Run `proto/peer-test/check.sh` from the checkout on Linux with Cargo, Nix
and a C toolchain. Nix provides protoc and the generated Python packages.
Set `CARGO_NET_OFFLINE=true` with a populated Cargo cache. The wrapper
requires one passing test. Other platforms skip with exit 77 because the
synthetic inbox fixture uses Linux process metadata.

The Rust test launches two disposable daemons and a collector. It passes
temporary connection settings over stdin to a separate Python process in a
fresh directory. Only the test harness examines the destination database.
The Python client imports standard library modules, gRPC and public generated
bindings. The fixture callback knows how to recognize the synthetic messages
in the collector's current JSON payloads. The client stores event bodies as
opaque bytes.

1. The Python peer uses A's ephemeral identity to call B's Messaging listener
   over mutual TLS. It discards the first successful Submit result without
   reading its receipt. Two new channels look up the original intent. Both
   must report the commit independently read from B by the harness.
2. A's collector reads B over the existing authenticated federation export.
   The client uses a scoped fixture machine identity on the collector's
   loopback History service. It commits each event with its opaque checkpoint,
   interrupts Watch after the first intent and closes the database.
3. A second distinct intent arrives while Watch is disconnected. A separate
   Page read witnesses its delivery before Watch reconnects. The reader reopens
   its own database and resumes through that delivery. It compares every
   event ID and body in order with a fresh Page traversal. A repeated ID,
   cursor gap or missing effect fails the proof. The fixture checks both
   deliveries against the synthetic inbox and the two acceptance rows.

The loss is at the application boundary. Transport still reports an OK status.
The source daemon supplies the node identity through its fixture configuration.
The Python process connects directly to B. This test does not exercise an
outbound daemon router, relay, browser, or a native internode History listener.
