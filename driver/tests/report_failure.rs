//! A crashed report step must not leave an earlier run's verdict standing.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

#[test]
fn failed_report_is_an_error_and_clears_the_old_status() {
    let d = std::env::temp_dir().join(format!("shieldsmith-driver-{}", std::process::id()));
    let work = d.join("work");
    fs::create_dir_all(&work).unwrap();
    // Stands in for the VMs: every step works except "report".
    let fake = d.join("limactl");
    fs::write(&fake, "#!/bin/sh\nfor a; do [ \"$a\" = report ] && { echo boom >&2; exit 101; }; done\nexit 0\n").unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(work.join("status"), "VERIFIED\n\n").unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_shieldsmith-driver")).arg("check").arg(&d).arg(d.join("s.bpf.c")).arg(&work)
        .env("PATH", format!("{}:{}", d.display(), std::env::var("PATH").unwrap())).output().unwrap();
    let left = work.join("status").exists();
    fs::remove_dir_all(&d).unwrap();
    assert!(!o.status.success(), "exit code hides the failure");
    assert!(!left, "old status survived");
    assert!(String::from_utf8_lossy(&o.stderr).contains("boom"));
}
