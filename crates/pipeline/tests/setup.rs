//! scripts/setup.sh, with a stand-in for git.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

#[test]
fn an_interrupted_checkout_is_not_taken_for_a_complete_tree() {
    let d = std::env::temp_dir().join(format!("shieldsmith-setup-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("scripts")).unwrap();
    fs::copy(concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/setup.sh"), d.join("scripts/setup.sh")).unwrap();
    // The checkout stops after Makefile, long before kernel/, unless $COMPLETE is set.
    let git = d.join("git");
    fs::write(&git, "#!/bin/sh\nif [ \"$1\" = init ]; then mkdir -p \"$3\"; exit; fi\n[ \"$3\" = checkout ] || exit 0\n\
        touch \"$2/Makefile\"\n[ -n \"${COMPLETE:-}\" ] || exit 1\nmkdir -p \"$2/kernel\" \"$2/upatches/kernel-cve\"\n\
        touch \"$2/kernel/signal.c\" \"$2/upatches/kernel-cve/vmlinux.h\"\n").unwrap();
    fs::set_permissions(&git, fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", d.display(), std::env::var("PATH").unwrap());
    let run = |complete: &str| Command::new("sh").arg(d.join("scripts/setup.sh")).env("PATH", &path).env("COMPLETE", complete).output().unwrap();
    assert!(!run("").status.success());
    let second = run("1");
    assert!(second.status.success(), "{second:?}");
    assert!(d.join("third_party/linux-v7.2/kernel/signal.c").exists(), "{}", String::from_utf8_lossy(&second.stdout));
    fs::remove_dir_all(d).unwrap();
}
