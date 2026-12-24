//! Hook arguments are compared between kernel source text and a kernel's BTF.

use checker::{btf::{Btf, plain_type}, elf::Object};
use std::process::Command;

#[test]
fn argument_types_read_the_same_from_btf_and_source() {
    // At most five arguments: the limit for a BPF function.
    for (n, types) in [["struct sock *", "const struct cred *", "unsigned long", "unsigned int", "mode_t2"], ["void *", "const char **", "union u *", "enum e", "int"]].iter().enumerate() {
        let p = std::env::temp_dir().join(format!("shieldsmith-btf-{}-{n}", std::process::id()));
        let (c, o) = (p.with_extension("c"), p.with_extension("o"));
        let args: Vec<String> = types.iter().enumerate().map(|(i, t)| format!("{t} a{i}")).collect();
        std::fs::write(&c, format!("struct sock {{ int x; }}; struct cred; union u {{ int x; }}; enum e {{ A }}; typedef unsigned short mode_t2;\n\
            __attribute__((section(\"x\"))) int f({}) {{ return 0; }}\n", args.join(", "))).unwrap();
        assert!(Command::new("clang").args(["-O2", "-g", "-target", "bpf", "-c"]).arg(&c).arg("-o").arg(&o).status().unwrap().success());
        let obj = Object::read(o.to_str().unwrap()).unwrap();
        let btf = Btf::parse(&obj.sections.iter().find(|s| s.name == ".BTF").unwrap().data).unwrap();
        assert_eq!(btf.arguments("f").unwrap(), types.map(plain_type));
        assert_eq!(btf.arguments("absent"), None);
        for f in [c, o] {
            std::fs::remove_file(f).unwrap();
        }
    }
}
