//! Accepting a bypass route is a reviewer's decision about one whole route
//! under one specification. Runs the real `prepare` on a three-call graph.

use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::Command;

#[test]
fn only_reviewed_whole_routes_are_accepted() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap();
    let ir = root.join("pipeline/cases/cve-2026-53362/ir.json");
    let hash = ir::Spec::parse(&serde_json::from_str(&fs::read_to_string(&ir).unwrap()).unwrap()).unwrap().hash();
    let d = std::env::temp_dir().join(format!("shieldsmith-routes-{}", std::process::id()));
    fs::create_dir_all(d.join("cg")).unwrap();
    fs::write(d.join("cg/a.cg"), "\
F e __arm64_sys_good a.c 1
N - r 2:@e:security_socket_sendmsg 3:@e:bug
F e __arm64_sys_bad a.c 5
N - r 6:@e:side_door
F e side_door a.c 8
N - r 9:@e:bug
F e security_socket_sendmsg a.c 12
H socket_sendmsg
N - r
F e bug a.c 15
N - r
").unwrap();
    let shield = d.join("in.bpf.c");
    let run = |review: Value, legacy: Value| {
        let case = json!({"cve": "CVE-2026-53362", "ir": ir, "review": review, "coverage": {"targets": [["a.c", "bug"]], "accepted": legacy}});
        fs::write(d.join("case.json"), case.to_string()).unwrap();
        let o = Command::new(env!("CARGO_BIN_EXE_shieldsmith")).arg("prepare").arg(&d).arg(&shield).arg(d.join("work"))
            .env("SHIELDSMITH_KGRAPH", d.join("cg")).output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let c: Value = serde_json::from_str(&fs::read_to_string(d.join("work/coverage.json")).unwrap()).unwrap();
        c["status"].as_str().unwrap().to_string()
    };
    let review = |hash: &str, route: &str| json!({"spec_sha256": hash, "by": "test", "accepted_routes": [{"route": route, "reason": "r"}]});
    // A program at side_door would cover the open route, if a comment counted.
    fs::write(&shield, "// SEC(\"lsm/socket_sendmsg\") SEC(\"fmod_ret/side_door\")\n__attribute__((section(\"lsm/socket_sendmsg\"), used)) int s(void *c) { return 0; }\n").unwrap();
    assert_eq!(run(Value::Null, Value::Null), "failed", "hook named only in a comment");
    fs::write(&shield, "__attribute__((section(\"lsm/socket_sendmsg\"), used)) int s(void *c) { return 0; }\n").unwrap();
    assert_eq!(run(Value::Null, Value::Null), "failed");
    assert_eq!(run(Value::Null, json!([{"route": "", "reason": "r"}])), "failed", "acceptance without a review");
    assert_eq!(run(review(&hash, "side_door"), Value::Null), "passed", "reviewed whole route");
    assert_eq!(run(review(&hash, ""), Value::Null), "failed", "empty route");
    assert_eq!(run(review(&hash, "side"), Value::Null), "failed", "part of a route");
    assert_eq!(run(review("0", "side_door"), Value::Null), "failed", "review of another specification");

    fs::remove_dir_all(d).unwrap();
}
