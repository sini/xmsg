use std::{
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
};

use serde_json::{json, Value};

fn program() -> Command {
    let mut command = Command::new(
        option_env!("CARGO_BIN_EXE_xmsg-executor-demo").expect("demo binary is packaged"),
    );
    command.env_clear();
    command
}

#[test]
fn demo_refuses_arbitrary_arguments() {
    let output = program().args(["--exec", "sh"]).output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn demo_acp_exact_prompt_yields_one_synthetic_permission_request() {
    let scratch = tempfile::tempdir().unwrap();
    let mut child = program()
        .arg("acp")
        .current_dir(scratch.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut next = |request: Value| {
        writeln!(input, "{request}").unwrap();
        let mut line = String::new();
        assert_ne!(output.read_line(&mut line).unwrap(), 0);
        serde_json::from_str::<Value>(&line).unwrap()
    };
    assert_eq!(
        next(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1}}))
            ["result"]["protocolVersion"],
        1
    );
    let session = next(json!({"jsonrpc":"2.0","id":2,"method":"session/new","params":{"cwd":"/ignored","mcpServers":[]}}))
        ["result"]["sessionId"].clone();
    let prompt = |id, text| {
        json!({"jsonrpc":"2.0","id":id,"method":"session/prompt","params":{
            "sessionId":session,"prompt":[{"type":"text","text":text}]
        }})
    };
    let permission = next(prompt(4, "demo approval"));
    assert_eq!(permission["method"], "session/request_permission");
    assert_eq!(permission["params"]["toolCall"]["title"], "Demo no-op");
    let update = next(json!({
        "jsonrpc":"2.0","id":permission["id"],
        "result":{"outcome":{"outcome":"selected","optionId":"once"}}
    }));
    assert_eq!(update["method"], "session/update");
    let mut line = String::new();
    output.read_line(&mut line).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["id"], 4);
    drop(input);
    assert!(child.wait().unwrap().success());
    assert_eq!(scratch.path().read_dir().unwrap().count(), 0);
}
