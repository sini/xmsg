import os, socket, sys, time
from pathlib import Path

args = sys.argv[1:]
if args[0] == "app-server":
    endpoint = args[2].removeprefix("unix://")
    assert os.environ["XMSG_EXECUTOR_CODEX_CONTROL_SOCKET"] == endpoint
    server = socket.socket(socket.AF_UNIX)
    server.bind(endpoint)
    os.chmod(endpoint, 0o600)
    server.listen()
    while True:
        with server.accept()[0] as connection:
            data = connection.recv(1024)
            if data == b"hello":
                connection.sendall(os.environ["CODEX_HOME"].encode())
            elif data:
                connection.sendall(Path(endpoint).parent.name.encode() + b":" + data)
else:
    assert args[0] == "--remote" and "--no-daemon" not in args
    assert "XMSG_EXECUTOR_CODEX_CONTROL_SOCKET" not in os.environ
    with socket.socket(socket.AF_UNIX) as connection:
        connection.connect(args[1].removeprefix("unix://"))
        connection.sendall(b"hello")
        assert connection.recv(512).decode() == os.environ["CODEX_HOME"]
    runtime = Path(args[1].removeprefix("unix://")).parent
    # The policy name is the readiness signal for both managed-backend tests.
    staged = runtime / "policy.tmp"
    staged.write_text(args[args.index("--sandbox") + 1])
    staged.replace(runtime / "policy")
    while not (runtime / "exit").exists():
        time.sleep(.02)
