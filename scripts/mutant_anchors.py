"""Check source-edit anchors without writing files or invoking a build."""

import sys
from pathlib import Path


def rewrite(text, old, new):
    count = text.count(old)
    if count != 1:
        raise ValueError(f"expected one source anchor, found {count}: {old!r}")
    return text.replace(old, new, 1)


def rewritten_sources(root, edits):
    sources = {}
    for filename, old, new in edits:
        source = root / filename
        try:
            text = sources[source] if source in sources else source.read_text()
            sources[source] = rewrite(text, old, new)
        except (OSError, ValueError) as error:
            raise ValueError(f"{filename}: {error}") from error
    return sources


def check_cases(names, validate):
    failed = False
    count = 0
    for name in names:
        count += 1
        try:
            validate(name)
        except (AssertionError, OSError, ValueError) as error:
            print(f"{name}: {error}", file=sys.stderr)
            failed = True
    if failed:
        raise SystemExit(1)
    print(f"{Path(sys.argv[0]).name}: {count} cases have unique anchors")


def check_anchors(root, cases):
    check_cases(cases, lambda name: rewritten_sources(root, cases[name]))
