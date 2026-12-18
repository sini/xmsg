from pathlib import Path
import base64,sys,os,sqlite3,hashlib,json,socket,threading,time,tempfile,subprocess,urllib.request,urllib.parse,shutil,re,contextlib
import tmjs_wr8b_live_acceptance as t
from playwright.sync_api import sync_playwright
UUID="22222222-2222-4222-8222-222222222222"
EID=UUID+"@live-j5"
MESSAGE="Synthetic approved Next delivery"
t.HOSTILE_LABEL="signed-in fixture"
t.sockets=[]
t.UUID=UUID
t.EID=EID
src=Path(t.__file__).read_text()
a=src.index('def start_source_node')
b=src.index('def start_oidc_idp')
snippet=src[a:b].replace('"agent-xss@live-j5"','EID').replace('"events": [],','''"events": [{"sequence":i,"source_at":now-100+i,"observed_at":now-100+i,"persisted_at":now-100+i,
                        "kind":"message_recorded","from":"bot@live-j5","to":EID,"message_id":f"proof-{i}",
                        "outcome":"delivered","thread_id":f"proof-{i}","available":"not_recorded"}
                        for i in range(int(urllib.parse.parse_qs(parsed.query).get("after",["0"])[0])+1,5)],''').replace('"next": 0,','"next": 4,')
exec(snippet,t.__dict__)
a=src.index('def start_reverse_proxy')
b=src.index('def session_handoff')
exec(src[a:b].replace('                if mutant == "proxy-drop-upgrade"', '                if is_upgrade: sockets.append(client)\n                if mutant == "proxy-drop-upgrade"'),t.__dict__)
def pin(path):
    data=subprocess.check_output(["openssl","x509","-in",str(path),"-pubkey","-noout"])
    return hashlib.sha256(subprocess.check_output(["openssl","pkey","-pubin","-outform","DER"],input=data)).hexdigest()

def run(root):
    children=[]
    try:
        ports=[t.free_port() for _ in range(5)]
        fed,mail,web,read,ip=ports
        p=t.openssl_gen_pki(root)
        node=base64.b32encode(bytes.fromhex(p["node_pin"])[:10]).decode().lower()
        EID=UUID+"@"+node
        t.EID=EID
        exec(snippet.replace("live-j5",node).replace("+1,5)","+1,state.total+1)").replace('"next": 4,','"next": state.total,'),t.__dict__)
        source=t.SourceNodeState()
        source.total=4
        srcsrv,srcport=t.start_source_node(p,source)
        issuer=f"https://localhost:{ip}"
        hits=[]
        oidc=t.start_oidc_idp(p,issuer,ip,hits)
        proxy=t.start_reverse_proxy(p,0,web,"")
        origin=f"https://127.0.0.1:{proxy.server_address[1]}"
        for d in ["s","r","state","chrome","home"]:
            (root/d).mkdir(mode=0o700)
        sock=socket.socket(socket.AF_UNIX)
        sock.bind(str(root/"r/inbox.sock"))
        sock.listen()
        deliveries=[]
        def accept():
            while True:
                c,_=sock.accept()
                with c:
                    deliveries.append(c.makefile("rb").read())
        threading.Thread(target=accept,daemon=True).start()
        pid=os.getpid()
        (root/"s"/f"{pid}.json").write_text(json.dumps(dict(pid=pid,sessionId=UUID,name="worker",cwd=str(root),status="idle",kind="interactive",startedAt=1000,updatedAt=2000,procStart=Path(f"/proc/{pid}/stat").read_text().split()[21],messagingSocketPath=str(root/"r/inbox.sock"))))
        (root/"peers.json").write_text(json.dumps({"peers":{"collector":{"pin":pin(p["client_crt"]),"address":"127.0.0.1:1","leaf":True,"allow":["send"],"principals":["mission-control"],"targets":[UUID]}},
             "owner_attested_send":{"accept":{"leaf":pin(p["client_crt"]),"owners":[{"issuer":issuer,"subject":"owner-sub-1"}]}}}))
        env=dict(os.environ,HOME=str(root/"home"),XDG_RUNTIME_DIR=str(root/"r"),SSL_CERT_FILE=str(p["ca_crt"]),RUST_LOG="warn",NO_PROXY="*",PROOF_NODE=node,PROOF_MAIL_PORT=str(mail),PROOF_CLIENT_CERT=str(p["client_crt"]),PROOF_CLIENT_KEY=str(p["client_key"]),PROOF_DEST_PIN=p["node_pin"])
        for name in list(env):
            if name.startswith(("XMSG_","CLAUDE_","CODEX_","AGY_")):env.pop(name)
        def launch(name,argv):
            child=subprocess.Popen([sys.argv[1],*map(str,argv)],env=env,stdout=(root/name).open("wb"),stderr=subprocess.STDOUT)
            children.append(child)
            return child
        daemon=launch("daemon",["serve","--db-path",root/"daemon.db","--sessions-dir",root/"s","--http-sock",root/"r/http.sock","--agent-sock",root/"r/agent.sock","--register-sock",root/"r/reg.sock","--fed-cert",p["node_crt"],"--fed-key",p["node_key"],"--peers-file",root/"peers.json","--fed-listen",f"127.0.0.1:{fed}"])
        secret=root/"secret"
        secret.write_text("synthetic-oidc-only\n")
        secret.chmod(0o600)
        (root/"config.json").write_text(json.dumps({
          "client_cert":str(p["client_crt"]),"client_key":str(p["client_key"]),
          "sources":[{"node":node,"address":f"127.0.0.1:{srcport}","pin":p["node_pin"],"labels":True}],
          "mission_control":{"preview_next":True,"public_origin":origin,"issuer":issuer,"accepted_iss":[issuer],"client_id":"mc-web-client",
          "client_secret_file":str(secret),"redirect_uri":origin+"/login/callback","allowlist":["owner@example.org"],
          "native_client_id":"xmsg-tui","send":{"http_socket":str(root/"r/http.sock")}}}))
        collector=launch("collector",["observe-collector","--config",root/"config.json","--state-dir",root/"state","--listen",f"127.0.0.1:{web}","--read-grpc-listen",f"127.0.0.1:{read}"])
        for _ in range(160):
            assert all(c.poll() is None for c in children),"child failed"
            if source.snapshot_hits and source.events_hits and (root/"r/http.sock").exists():break
            time.sleep(.1)
        else:raise RuntimeError("collector not ready")
        with sqlite3.connect(root/"daemon.db") as db:
            db.execute("INSERT OR REPLACE INTO session_activity_meta VALUES(1,?,1)",("0"*32,))
            db.execute("INSERT OR REPLACE INTO session_activity(address,harness,incarnation,owner_pid,owner_started_at,owner_boot_id,state,open_correlations,changed_at,fresh_at) VALUES(?,'claude',1,?,?,?,'working','[]',?,?)",(UUID,pid,int(Path(f"/proc/{pid}/stat").read_text().split()[21]),Path("/proc/sys/kernel/random/boot_id").read_text().strip(),int(time.time()),int(time.time())))
        with sync_playwright() as pw:
            browser=pw.chromium.launch(executable_path=shutil.which("chromium"),headless=True,args=["--ignore-certificate-errors","--disable-background-networking"])
            ctx=browser.new_context(ignore_https_errors=True)
            page=ctx.new_page()
            page.set_default_timeout(15000)
            errors=[]
            page.on("pageerror",lambda exc:errors.append(str(exc)))
            messages=[]
            def track(ws):
                def record(direction,payload):
                    data=json.loads(payload)
                    messages.append((direction,data))
                    print(direction,data.get("type"),data.get("code",""),data.get("outcome",""),data.get("re",""))
                ws.on("framesent",lambda payload:record("out",payload))
                ws.on("framereceived",lambda payload:record("in",payload))
            try:
                page.goto(origin+"/",wait_until="domcontentloaded")
                page.locator("a[href='/login']").click()
                page.wait_for_selector("[data-connection-badge='Live']")
                page.on("websocket",track)
                page.goto(origin+"/next/#/c/"+node+"/"+urllib.parse.quote(EID,safe="")+"/1",wait_until="domcontentloaded")
                page.locator("[data-draft]").wait_for()
                page.locator('[data-item="msg:proof-4:"]').wait_for()
                assert page.locator('[data-item="msg:proof-1:"]').count()==0
                print("PASS latest visible in signed-in Next")
                before=len(messages)
                prior=[m for way,m in messages if way=="in" and m["type"]=="hello" and "observe" in m["capabilities"]][0]
                ctx.set_offline(True)
                for transport in list(t.sockets):
                    with contextlib.suppress(OSError):transport.shutdown(socket.SHUT_RDWR)
                hits_before=source.events_hits
                source.total=5
                for _ in range(170):
                    page.wait_for_timeout(100)
                    if source.events_hits>=hits_before+2:break
                assert source.events_hits>=hits_before+2
                ctx.set_offline(False)
                for _ in range(160):
                    page.wait_for_timeout(100)
                    if any(m["type"]=="continuity_ready" for _,m in messages[before:]):break
                newer=messages[before:]
                assert any(m["type"]=="continuity_ready" for _,m in newer)

                assert any(m["type"]=="subscribed" and m["sub"]=="fleet" and m["mode"]=="snapshot" for way,m in newer if way=="in")
                assert any(m["type"]=="hello" and m["connection"]!=prior["connection"] and m["actor"]["principal"]==prior["actor"]["principal"] and m["actor"].get("send_scope")==prior["actor"].get("send_scope") for way,m in newer if way=="in")
                page.locator('[data-item="msg:proof-5:"]').wait_for()
                assert not any(m.get("type")=="event" and m.get("delta",{}).get("kind")=="exchange" for _,m in newer)
                assert "replayed=1" in (root/"collector").read_text()
                print("PASS fresh connection same actor/scope, forced WS snapshot, event 5 from History.Watch")
                button=page.locator("[data-session-details-toggle]")
                if button.get_attribute("aria-expanded")!="true":button.click()
                page.locator("[data-coverage] summary").click()
                page.get_by_role("button",name="Load older history").click()
                button.click()
                page.locator('[data-item="msg:proof-1:"]').wait_for()
                print("PASS older DOM")
                page.locator("[data-draft]").fill(MESSAGE)
                page.keyboard.press("Enter")
                page.locator('[data-send-state="sent"]').wait_for(timeout=20000)
                mid=page.locator("[data-send-state]").get_attribute("data-message-id")
                receipt=page.locator("[data-send-state]").inner_text()
                assert mid and mid in receipt
                for _ in range(50):
                    if deliveries:break
                    page.wait_for_timeout(50)
                page.wait_for_timeout(500)
                assert len(deliveries)==1 and MESSAGE.encode() in deliveries[0]
                issued=[m for direction,m in messages if direction=="out"]
                assert sum(m["type"]=="commit" for m in issued)==1
                commit=next(m for m in issued if m["type"]=="commit")
                lookup=[m for m in issued if m["type"]=="lookup"]
                assert len(lookup)==1 and lookup[0]["request_id"]==commit["request_id"]
                assert any(m["type"]=="receipt" and m.get("re")==lookup[0]["id"] and m.get("outcome")=="admitted" for direction,m in messages if direction=="in")
                assert any(m["type"]=="history" and m.get("before") for m in issued)
                assert sum(m["type"]=="prepare" for m in issued)==1
                logs=(root/"collector").read_text()
                actor=re.search(r"PROOF Messaging.Submit actor=(\S+)",logs)[1]
                assert actor==prior["actor"]["principal"] and prior["actor"]["class"]=="browser"
                assert "PROOF Directory.Snapshot actor="+actor in logs
                assert "PROOF Lookup actor="+actor in logs
                with sqlite3.connect(root/"daemon.db") as db:
                    rows=db.execute("select a.intent_id,a.commit_id,m.return_session_id,m.outcome from mail_acceptance a join messages m on a.intent_id=m.id").fetchall()
                assert len(rows)==1 and rows[0][0]==mid and rows[0][2:]==("mission-control","delivered")
                assert rows[0][1] in receipt and rows[0][1]!=mid
                assert 'authority="mc-attested-owner"' in json.loads(deliveries[0])["message"]["content"]
                assert logs.count("PROOF Destination.Lookup")==1
                assert "older=true" in logs
                assert logs.count("PROOF Messaging.Submit")==1 and "PROOF lost destination response" in logs
                assert rows[0][1] in logs and "PROOF History.Latest actor="+actor in logs
                print("PASS one actor, one durable commit, one delivery, one lookup",receipt)
                assert not errors,errors
            except Exception:
                print("UI",page.locator("body").inner_text()[:1100],errors[:3],page.locator("[data-item]").evaluate_all("a=>a.map(n=>n.dataset.item).slice(0,12)"))
                raise
            finally:browser.close()
    finally:
        for c in children:
            if c.poll() is None:c.terminate()
            try:c.wait(4)
            except subprocess.TimeoutExpired:c.kill();c.wait()
        for name in ("collector","daemon"):
            if (root/name).exists():
                for line in (root/name).read_text().splitlines():
                    if "PROOF" in line or "panicked" in line or (len(line)<190 and any(s in line.lower() for s in ("error","invalid","failed","refused"))):
                        print(name,re.sub("actor=\\S+","actor=<synthetic>",line)[:190])
if __name__=="__main__":
    with tempfile.TemporaryDirectory(prefix="zproof-") as root:run(Path(root))
