"""Test-only installed Python 3 oracle, not a pinned Python 3.7.9 runtime."""
import json
import re
import sys

assert sys.version_info.major == 3
inputs = [b"", bytes(range(256)), b"'", b'"', b"'\"", b"\\\t\n\r"]
inputs += [bytes([value]) for value in range(256)]
patterns = [
    "", "^b", "hello", "h.llo", "(?:hello|world)", "(?=hello)hello", "(?!world)hello",
    "[a-z]+", "[^a-z]", r"\bhello\b", r"\A", r"\d+", r"\w+", r"\s",
    "(?i)HELLO", "(?i:HELLO)", "(?i:HE)(?-i:llo)", "l{1,2}", "l+?",
    r"\x62", r"[a-z0-9_]", r"\'", "[a-]", "[-a]", r"\$",
    r"[\<]", r"[\>]", r"[\<\>]", r"[^\<\>]", r"[\<-\>]",
]
match_inputs = [b"", b"hello", b"world", b"123", b"HELLO", b"a b", b"a\nb", b"'\"", b"<", b">", b"=", b"<hello>", bytes(range(256))]
comparisons = []
for data in match_inputs:
    for pattern in patterns:
        comparisons.append({"hex": data.hex(), "pattern": pattern, "text": bool(re.search(pattern, str(data))), "bytes": bool(re.search(pattern.encode("ascii"), data.hex().encode("ascii")))})
print(json.dumps({"repr": [{"hex": value.hex(), "text": str(value)} for value in inputs], "matches": comparisons}))
