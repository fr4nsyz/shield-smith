/* Just enough of the kernel's types for the tests, so they run without
 * third_party. Offsets are made up; field names and sizes match v7.2. */
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)
typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef int __s32;

struct sock_common {
	__u64 skc_addrpair;
	__u16 skc_family;
};
struct sock {
	struct sock_common __sk_common;
	__u32 sk_pad;
	__u16 sk_protocol;
	__u16 sk_type;
};
struct socket {
	__u64 state;
	struct sock *sk;
};
struct msghdr {
	void *msg_name;
	__u32 msg_flags;
};
#pragma clang attribute pop
