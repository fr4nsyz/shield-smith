import json, sys
r = json.load(sys.stdin)
print(r["object"], "paths:", r["paths"])
for x in r["results"]:
    print("  %-26s %-24s %s" % (x["assume"], x["obligation"], x["status"]))
    c = x.get("cex")
    if c:
        print("      path", c.get("path"), "|", " ".join(c.get("model", c.get("z3", "")).split())[:500])
