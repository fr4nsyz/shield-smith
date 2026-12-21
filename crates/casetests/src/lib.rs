//! Shared helpers for the per-CVE behavior tests. Each test binary prints one
//! JSON object mapping case name to "allowed", "denied" or "error:<errno>".

use std::io::Error;

// Linux errno value; the libc crate omits it off Linux, where these tests only
// build (they run in the Linux test VM), so name it so the workspace compiles
// on a macOS or BSD developer host too.
const ENOKEY: i32 = 126;

pub fn errname(e: i32) -> String {
    let n = match e {
        libc::EPERM => "EPERM",
        libc::EACCES => "EACCES",
        libc::EBUSY => "EBUSY",
        libc::EINVAL => "EINVAL",
        ENOKEY => "ENOKEY",
        libc::EOVERFLOW => "EOVERFLOW",
        libc::EAGAIN => "EAGAIN",
        libc::ENOENT => "ENOENT",
        libc::ENOPROTOOPT => "ENOPROTOOPT",
        libc::EADDRINUSE => "EADDRINUSE",
        _ => return e.to_string(),
    };
    n.to_string()
}

/// -1 -> Err(errno), anything else -> Ok(value).
pub fn sys(r: isize) -> Result<isize, i32> {
    if r < 0 { Err(Error::last_os_error().raw_os_error().unwrap_or(0)) } else { Ok(r) }
}

/// Map a result to allowed/denied; `deny` lists the errnos that mean "refused".
pub fn verdict<T>(r: Result<T, i32>, deny: &[i32]) -> String {
    match r {
        Ok(_) => "allowed".into(),
        Err(e) if deny.contains(&e) => "denied".into(),
        Err(e) => format!("error:{}", errname(e)),
    }
}

pub fn print(cases: &[(&str, String)]) {
    let m: serde_json::Map<String, serde_json::Value> =
        cases.iter().map(|(k, v)| (k.to_string(), serde_json::Value::String(v.clone()))).collect();
    println!("{}", serde_json::Value::Object(m));
}

pub fn pipe_with(data: &[u8]) -> Result<(i32, i32), i32> {
    let mut fds = [0i32; 2];
    sys(unsafe { libc::pipe(fds.as_mut_ptr()) } as isize)?;
    sys(unsafe { libc::write(fds[1], data.as_ptr().cast(), data.len()) })?;
    Ok((fds[0], fds[1]))
}

pub fn close(fd: i32) {
    unsafe { libc::close(fd) };
}
