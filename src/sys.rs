// Raw Linux (aarch64 / asm-generic) syscalls and constants. No crates.
#![allow(non_camel_case_types, dead_code)]

pub type c_int = i32;
pub type c_uint = u32;
pub type size_t = usize;
pub type ssize_t = isize;
pub type socklen_t = u32;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct epoll_event {
    pub events: u32,
    pub data: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct sockaddr_in {
    pub sin_family: u16,
    pub sin_port: u16,
    pub sin_addr: u32,
    pub sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

unsafe extern "C" {
    pub fn epoll_create1(flags: c_int) -> c_int;
    pub fn epoll_ctl(epfd: c_int, op: c_int, fd: c_int, event: *mut epoll_event) -> c_int;
    pub fn epoll_wait(epfd: c_int, events: *mut epoll_event, maxevents: c_int, timeout: c_int) -> c_int;
    pub fn accept4(fd: c_int, addr: *mut sockaddr_in, addrlen: *mut socklen_t, flags: c_int) -> c_int;
    pub fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    pub fn bind(fd: c_int, addr: *const sockaddr_in, len: socklen_t) -> c_int;
    pub fn listen(fd: c_int, backlog: c_int) -> c_int;
    pub fn setsockopt(fd: c_int, level: c_int, name: c_int, val: *const u8, len: socklen_t) -> c_int;
    pub fn getsockopt(fd: c_int, level: c_int, name: c_int, val: *mut u8, len: *mut socklen_t) -> c_int;
    pub fn recv(fd: c_int, buf: *mut u8, len: size_t, flags: c_int) -> ssize_t;
    pub fn send(fd: c_int, buf: *const u8, len: size_t, flags: c_int) -> ssize_t;
    pub fn close(fd: c_int) -> c_int;
    pub fn connect(fd: c_int, addr: *const sockaddr_in, len: socklen_t) -> c_int;
    pub fn clock_gettime(clk: c_int, ts: *mut timespec) -> c_int;
}

pub const AF_INET: c_int = 2;
pub const SOCK_STREAM: c_int = 1;
pub const SOCK_NONBLOCK: c_int = 0x800;
pub const SOCK_CLOEXEC: c_int = 0x80000;

pub const SOL_SOCKET: c_int = 1;
pub const SO_REUSEADDR: c_int = 2;
pub const SO_SNDBUF: c_int = 7;
pub const SO_RCVBUF: c_int = 8;
pub const SO_KEEPALIVE: c_int = 9;
pub const SO_ERROR: c_int = 4;
pub const SO_REUSEPORT: c_int = 15;
pub const IPPROTO_TCP: c_int = 6;
pub const TCP_NODELAY: c_int = 1;
pub const TCP_KEEPIDLE: c_int = 4;
pub const TCP_KEEPINTVL: c_int = 5;
pub const TCP_KEEPCNT: c_int = 6;
pub const TCP_USER_TIMEOUT: c_int = 18;

pub const EPOLL_CLOEXEC: c_int = 0x80000;
pub const EPOLL_CTL_ADD: c_int = 1;
pub const EPOLL_CTL_MOD: c_int = 3;
pub const EPOLL_CTL_DEL: c_int = 2;
pub const EPOLLIN: u32 = 0x001;
pub const EPOLLOUT: u32 = 0x004;
pub const EPOLLERR: u32 = 0x008;
pub const EPOLLHUP: u32 = 0x010;
pub const EPOLLRDHUP: u32 = 0x2000;

pub const MSG_PEEK: c_int = 2;
pub const MSG_DONTWAIT: c_int = 0x40;
pub const MSG_NOSIGNAL: c_int = 0x4000;

pub const EAGAIN: c_int = 11;
pub const EINTR: c_int = 4;
pub const EINPROGRESS: c_int = 115;
pub const EISCONN: c_int = 106;

pub const CLOCK_MONOTONIC: c_int = 1;

/// Monotonic milliseconds, truncated to 32 bits. Timeouts use wrapping diffs.
pub fn now_ms() -> u32 {
    let mut ts = timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe {
        clock_gettime(CLOCK_MONOTONIC, &mut ts);
    }
    ((ts.tv_sec as u64 * 1000 + ts.tv_nsec as u64 / 1_000_000) & 0xFFFF_FFFF) as u32
}

pub fn now_ns() -> u64 {
    let mut ts = timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe {
        clock_gettime(CLOCK_MONOTONIC, &mut ts);
    }
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

pub fn errno() -> c_int {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// True when `now` has reached `deadline`.
#[inline]
pub fn due(now: u32, deadline: u32) -> bool {
    now.wrapping_sub(deadline) < 0x8000_0000
}

pub fn make_addr(ip: [u8; 4], port: u16) -> sockaddr_in {
    sockaddr_in {
        sin_family: AF_INET as u16,
        sin_port: port.to_be(),
        sin_addr: u32::from_ne_bytes(ip),
        sin_zero: [0; 8],
    }
}

pub unsafe fn set_opt(fd: c_int, level: c_int, name: c_int, val: c_int) -> c_int {
    unsafe { setsockopt(fd, level, name, &val as *const c_int as *const u8, 4) }
}
