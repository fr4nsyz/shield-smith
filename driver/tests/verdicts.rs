//! What the driver leaves behind and how it exits, with a stand-in for the VMs.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const OUTPUTS: [&str; 6] = ["status", "report.json", "summary.txt", "feedback.txt", "vm.json", "shield.o"];

struct Bench {
    dir: PathBuf,
    work: PathBuf,
}

impl Bench {
    /// `fails` is the step that crashes; otherwise "report" writes `verdict`.
    fn new(name: &str, fails: &str, verdict: &str) -> Bench {
        let dir = std::env::temp_dir().join(format!("shieldsmith-driver-{}-{name}", std::process::id()));
        let work = dir.join("work");
        fs::create_dir_all(&work).unwrap();
        let fake = dir.join("limactl");
        fs::write(&fake, format!("#!/bin/sh\nstep=$5\nfor last; do :; done\n[ \"$step\" = \"{fails}\" ] && {{ echo boom >&2; exit 101; }}\n\
                                  [ \"$step\" = report ] && printf '{verdict}\\n\\n' > \"$last/status\"\nexit 0\n")).unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        // What an earlier, successful run left in the same directory.
        for f in OUTPUTS {
            fs::write(work.join(f), "VERIFIED\n\n").unwrap();
        }
        Bench { dir, work }
    }

    fn run(&self, args: &[&Path]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_shieldsmith-driver")).args(args)
            .env("PATH", format!("{}:{}", self.dir.display(), std::env::var("PATH").unwrap())).output().unwrap()
    }

    fn check(&self) -> Output {
        self.run(&[Path::new("check"), &self.dir, &self.dir.join("s.bpf.c"), &self.work])
    }

    fn build(&self) -> Output {
        self.run(&[Path::new("build"), &self.dir, &self.work])
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn a_crashed_step_is_an_error_and_leaves_no_earlier_result() {
    for (step, build) in [("compile", true), ("prepare", true), ("prepare", false), ("report", false)] {
        let b = Bench::new(&format!("{step}-{build}"), step, "VERIFIED");
        let o = if build { b.build() } else { b.check() };
        assert!(!o.status.success(), "{step}: exit code hides the failure");
        assert!(String::from_utf8_lossy(&o.stderr).contains("boom"), "{step}");
        let left: Vec<_> = OUTPUTS.iter().filter(|f| b.work.join(f).exists()).collect();
        assert!(left.is_empty(), "{step}: earlier {left:?} survived");
    }
}

#[test]
fn only_verified_exits_zero() {
    for (verdict, code) in [("VERIFIED", 0), ("REJECTED", 3), ("UNVERIFIED", 4), ("PARTIALLY_VERIFIED", 5), ("nonsense", 1)] {
        let b = Bench::new(&format!("exit-{verdict}"), "none", verdict);
        assert_eq!(b.check().status.code(), Some(code), "check, {verdict}");
        assert_eq!(b.build().status.code(), Some(code), "build, {verdict}");
    }
}
