//! Scripted app-server peer for an already subscribed disposable thread.
//! The descriptor pair cannot reach a real app-server.
use super::WsUnixClient;
use serde_json::{json, Value};
use std::{
    cell::RefCell,
    io::{BufRead, BufReader, Read, Write},
    os::unix::net::UnixStream,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const BOUND: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Script {
    Delayed,
    RealObserved,
    AckOnly,
    NoMarker,
    NonCompactionTurn,
    Busy,
    Automatic,
    LostAck,
    DropAfterItem,
    Interrupted,
    WrongItem,
    WrongTerminalItem,
    ReversedTime,
    OtherThread,
}

fn receive(socket: &mut BufReader<UnixStream>) -> Value {
    let mut header = [0; 2];
    socket.read_exact(&mut header).unwrap();
    assert_eq!(header[0], 0x81);
    assert_ne!(header[1] & 128, 0);
    let len = match header[1] & 127 {
        127 => panic!("unexpected large fixture request"),
        126 => {
            let mut n = [0; 2];
            socket.read_exact(&mut n).unwrap();
            u16::from_be_bytes(n) as usize
        }
        n => n as usize,
    };
    let mut mask = [0; 4];
    socket.read_exact(&mut mask).unwrap();
    let mut data = vec![0; len];
    socket.read_exact(&mut data).unwrap();
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= mask[i % 4]
    }
    serde_json::from_slice(&data).unwrap()
}

fn emit(socket: &mut BufReader<UnixStream>, frame: &Value) {
    let data = serde_json::to_vec(frame).unwrap();
    let mut packet = vec![0x81];
    if data.len() < 126 {
        packet.push(data.len() as u8)
    } else {
        packet.push(126);
        packet.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes())
    }
    packet.extend(data);
    socket.get_mut().write_all(&packet).unwrap();
}

fn events(script: Script) -> Vec<Value> {
    if script == Script::RealObserved {
        return vec![
            json!({"method":"thread/status/changed","params":{"threadId":"thread","status":{"type":"active","activeFlags":[]}},"emittedAtMs":100000}),
            json!({"method":"turn/started","params":{"threadId":"thread","turn":{"id":"t2","status":"inProgress"}},"emittedAtMs":100000}),
            json!({"method":"item/started","params":{"threadId":"thread","turnId":"t2","item":{"id":"i2","type":"contextCompaction"}},"emittedAtMs":100001}),
            json!({"method":"thread/tokenUsage/updated","params":{"threadId":"thread","turnId":"t2"},"emittedAtMs":100002}),
            json!({"method":"account/rateLimits/updated","params":{},"emittedAtMs":100002}),
            json!({"method":"item/completed","params":{"threadId":"thread","turnId":"t2","item":{"id":"i2","type":"contextCompaction"}},"emittedAtMs":100002}),
            json!({"method":"thread/status/changed","params":{"threadId":"thread","status":{"type":"idle"}},"emittedAtMs":100003}),
            json!({"method":"turn/completed","params":{"threadId":"thread","turn":{"id":"t2","status":"completed"}},"emittedAtMs":100003}),
        ];
    }
    if script == Script::NonCompactionTurn {
        return vec![
            json!({"method":"turn/started","params":{"threadId":"thread","turn":{"id":"t2","status":"inProgress"}},"emittedAtMs":100000}),
            json!({"method":"item/started","params":{"threadId":"thread","turnId":"t2","item":{"id":"i2","type":"agentMessage"}},"emittedAtMs":100001}),
            json!({"method":"item/completed","params":{"threadId":"thread","turnId":"t2","item":{"id":"i2","type":"agentMessage"}},"emittedAtMs":100002}),
            json!({"method":"turn/completed","params":{"threadId":"thread","turn":{"id":"t2","status":"completed"}},"emittedAtMs":100003}),
        ];
    }
    let thread = if script == Script::OtherThread {
        "different"
    } else {
        "thread"
    };
    let turn = if script == Script::Automatic {
        "t1"
    } else {
        "t2"
    };
    let item = json!({"type":"contextCompaction","id":"i2"});
    let mut end = item.clone();
    if script == Script::WrongItem {
        end["id"] = json!("another")
    }
    let status = if script == Script::Interrupted {
        "interrupted"
    } else {
        "completed"
    };
    let mut frames = vec![
        json!({"method":"turn/started","params":{"threadId":thread,"turn":{"id":turn,"status":"inProgress","items":[]}}}),
        json!({"method":"item/started","params":{"threadId":thread,"turnId":turn,"item":item,"startedAtMs":100001}}),
        json!({"method":"item/completed","params":{"threadId":thread,"turnId":turn,"item":end,"completedAtMs":100002}}),
        json!({"method":"turn/completed","params":{"threadId":thread,"turn":{"id":turn,"status":status,"items":[item]}}}),
    ];
    if script == Script::WrongTerminalItem {
        frames[3]["params"]["turn"]["items"][0]["id"] = json!("different");
    }
    if script == Script::ReversedTime {
        frames[2]["params"]["completedAtMs"] = json!(99999);
    }
    if script == Script::NoMarker {
        frames.drain(1..3);
        frames[1]["params"]["turn"]["items"] = json!([]);
    }
    frames
}

fn serve(stream: UnixStream, script: Script, gate: mpsc::Receiver<()>) -> (usize, Vec<Value>) {
    stream.set_read_timeout(Some(BOUND)).unwrap();
    stream.set_write_timeout(Some(BOUND)).unwrap();
    let mut socket = BufReader::new(stream);
    let mut headers = String::new();
    while !headers.ends_with("\r\n\r\n") {
        assert!(socket.read_line(&mut headers).unwrap() > 0 && headers.len() < 4096);
    }
    assert!(headers.contains("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=="));
    socket.get_mut().write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n").unwrap();
    let init = receive(&mut socket);
    assert_eq!(init["method"], "initialize");
    emit(
        &mut socket,
        &json!({"id":init["id"],"result":{"userAgent":"fixture","codexHome":"/scratch","platformFamily":"unix","platformOs":"linux"}}),
    );
    assert_eq!(receive(&mut socket)["method"], "initialized");
    let status = receive(&mut socket);
    assert_eq!(status["method"], "mcpServerStatus/list");
    assert_eq!(
        status["params"],
        json!({"serverName":"xmsg","detail":"toolsAndAuthOnly"})
    );
    emit(
        &mut socket,
        &json!({"id":status["id"],"result":{"nextCursor":null,"data":[{
            "name":"xmsg","authStatus":"unsupported","resources":[],"resourceTemplates":[],
            "tools":{"list":{"name":"list","inputSchema":{"type":"object"}}}
        }]}}),
    );
    if script == Script::Busy {
        emit(&mut socket, &events(Script::Automatic)[0]);
        assert!(
            socket.fill_buf().unwrap().is_empty(),
            "unexpected interrupt or write while busy"
        );
        return (0, vec![]);
    }
    let request = receive(&mut socket);
    assert_eq!(request["method"], "thread/compact/start");
    assert_eq!(request["params"], json!({"threadId":"thread"}));
    let frames = events(script);
    if script == Script::LostAck {
        return (1, frames);
    }
    emit(&mut socket, &json!({"id":request["id"],"result":{}}));
    gate.recv_timeout(BOUND)
        .expect("release delayed notifications");
    if script != Script::AckOnly {
        for (index, frame) in frames.iter().enumerate() {
            emit(&mut socket, frame);
            if index == 2 && script == Script::DropAfterItem {
                return (1, vec![]);
            }
        }
    }
    socket
        .get_mut()
        .shutdown(std::net::Shutdown::Write)
        .unwrap();
    assert!(
        socket.fill_buf().unwrap().is_empty(),
        "unexpected second request"
    );
    (1, vec![])
}

pub(crate) struct Peer {
    client: RefCell<WsUnixClient>,
    gate: mpsc::Sender<()>,
    server: thread::JoinHandle<(usize, Vec<Value>)>,
}

impl Peer {
    pub(crate) fn new(script: Script) -> Self {
        let (client, server) = UnixStream::pair().unwrap();
        let (gate, wait) = mpsc::channel();
        let server = thread::spawn(move || serve(server, script, wait));
        let deadline = Instant::now() + BOUND;
        let mut client = WsUnixClient::handshake(client, deadline).unwrap();
        let init = client
            .request(
                1,
                "initialize",
                json!({"clientInfo":{"name":"test","version":"1"}}),
                deadline,
            )
            .unwrap();
        assert!(init["result"].is_object());
        client.notify("initialized", json!({})).unwrap();
        let status = client
            .request(
                2,
                "mcpServerStatus/list",
                json!({"serverName":"xmsg","detail":"toolsAndAuthOnly"}),
                deadline,
            )
            .unwrap();
        assert_eq!(status["result"]["data"][0]["tools"]["list"]["name"], "list");
        Self {
            client: RefCell::new(client),
            gate,
            server,
        }
    }
    pub(crate) fn submit(&self) {
        let request = json!({"jsonrpc":"2.0","id":3,"method":"thread/compact/start","params":{"threadId":"thread"}});
        self.client
            .borrow_mut()
            .write_text(&serde_json::to_vec(&request).unwrap())
            .unwrap();
    }
    pub(crate) fn read(&self) -> Option<Value> {
        let mut client = self.client.borrow_mut();
        if client.buf.is_empty() {
            let mut first = [0];
            if client
                .stream
                .read(&mut first)
                .expect("fixture stream read failed")
                == 0
            {
                return None;
            }
            client.buf.push(first[0]);
        }
        Some(
            client
                .read_text(Instant::now() + BOUND)
                .expect("invalid or incomplete fixture frame"),
        )
    }
    pub(crate) fn release(&self) {
        self.gate.send(()).unwrap()
    }
    pub(crate) fn finish(self) -> (usize, Vec<Value>) {
        drop(self.client);
        self.server.join().unwrap()
    }
}
