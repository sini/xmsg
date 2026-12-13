"""Print the one library test executable from Cargo's JSON build messages."""
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    executables = {
        artifact["executable"]
        for artifact in map(json.loads, stream)
        if artifact.get("reason") == "compiler-artifact"
        and artifact["profile"]["test"]
        and artifact["target"]["kind"] == ["lib"]
        and artifact.get("executable")
    }
if len(executables) != 1:
    sys.exit("expected exactly one library test executable")
print(executables.pop())
