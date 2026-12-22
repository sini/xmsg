"""Instrument writer-lock admission in the disposable probe checkout."""

from pathlib import Path
p = Path('src/codex.rs')
s = p.read_text()
old = 'let Ok(watch) = LockLeaseWatch::install(&canon_home, root_id) else {\n                continue;\n            };'
new = '''let watch = match LockLeaseWatch::install(&canon_home, root_id) {
    Ok(watch) => watch,
    Err(error) => { eprintln!("XF6 install root={root_id} pid={owner_pid}: {error}"); continue; }
};'''
assert s.count(old) == 1
s = s.replace(old, new)
old = '.verify_continuity(&config.proc_root, owner_pid, owner_starttime)\n                .is_err()'
new = '.verify_continuity(&config.proc_root, owner_pid, owner_starttime)\n                .inspect_err(|error| eprintln!("XF6 verify root={root_id} pid={owner_pid}: {error}"))\n                .is_err()'
assert s.count(old) == 1
p.write_text(s.replace(old, new))
