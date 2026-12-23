// Loopback load generator for the chat server. Epoll client, no crates.
// Mixes: waiting users (short poll), chat users (long-poll + sends), global readers.

use randoms_chat_challenge::sys::*;
use std::mem::size_of;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

const ROLE_WAIT: u8 = 0;
const ROLE_CHAT: u8 = 1;
const ROLE_GLOBAL: u8 = 2;
const REQ_WAIT: u8 = 1;
const REQ_SEND: u8 = 2;
const REQ_RECV: u8 = 3;
const REQ_LEAVE: u8 = 4;
const REQ_GGET: u8 = 5;
const ST_IDLE: u8 = 0;
const ST_CONNECT: u8 = 1;
const ST_RESP: u8 = 2;
const RBUF: usize = 1536;

#[derive(Default)]
struct Stats {
    reqs: AtomicU64,
    ok200: AtomicU64,
    ok204: AtomicU64,
    s400: AtomicU64,
    s410: AtomicU64,
    s429: AtomicU64,
    s503: AtomicU64,
    other: AtomicU64,
    net_err: AtomicU64,
    connects: AtomicU64,
    matches: AtomicU64,
    bytes: AtomicU64,
}

#[derive(Clone, Copy)]
struct Cfg {
    addr: sockaddr_in,
    poll_ms: u32,
    msg_ms: u32,
    gpoll_ms: u32,
    budget: u32,
}

#[derive(Clone, Copy)]
struct LC {
    role: u8,
    req: u8,
    state: u8,
    sender: bool,
    in_chat: bool,
    next_is_leave: bool,
    g_init: bool,
    fd: i32,
    r: [u8; 16],
    s: [u8; 16],
    k: [u8; 65],
    peer_s: [u8; 16],
    gval: u32,
    since: u32,
    timer: u32,
    deadline: u32,
    next_send: u32,
    rlen: u16,
    _pad: u16,
}

impl Default for LC {
    fn default() -> Self {
        LC {
            role: 0,
            req: 0,
            state: ST_IDLE,
            sender: false,
            in_chat: false,
            next_is_leave: false,
            g_init: false,
            fd: -1,
            r: [0; 16],
            s: [0; 16],
            k: [0; 65],
            peer_s: [0; 16],
            gval: 0,
            since: 0,
            timer: 0,
            deadline: 0,
            next_send: 0,
            rlen: 0,
            _pad: 0,
        }
    }
}

// ---------- small helpers ----------
fn due(now: u32, deadline: u32) -> bool {
    now.wrapping_sub(deadline) < 0x8000_0000
}
fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}
fn put(dst: &mut [u8], o: &mut usize, s: &[u8]) {
    let n = s.len();
    dst[*o..*o + n].copy_from_slice(s);
    *o += n;
}
fn write_u32(dst: &mut [u8], mut n: u32) -> usize {
    let mut tmp = [0u8; 10];
    let mut i = 10;
    if n == 0 {
        dst[0] = b'0';
        return 1;
    }
    while n > 0 {
        i -= 1;
        tmp[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    let len = 10 - i;
    dst[..len].copy_from_slice(&tmp[i..]);
    len
}
fn hex_encode(src: &[u8], dst: &mut [u8]) -> usize {
    const H: &[u8; 16] = b"0123456789abcdef";
    for (i, &b) in src.iter().enumerate() {
        dst[i * 2] = H[(b >> 4) as usize];
        dst[i * 2 + 1] = H[(b & 15) as usize];
    }
    src.len() * 2
}
fn hex_decode(src: &[u8], dst: &mut [u8]) -> bool {
    if src.len() % 2 != 0 || src.len() / 2 > dst.len() {
        return false;
    }
    let v = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    for i in 0..src.len() / 2 {
        match (v(src[i * 2]), v(src[i * 2 + 1])) {
            (Some(a), Some(b)) => dst[i] = (a << 4) | b,
            _ => return false,
        }
    }
    true
}

/// Parse "HTTP/1.1 200 ..." + headers. Returns (status, body_start, body_end) when complete.
fn parse_resp(buf: &[u8]) -> Option<(u16, usize, usize)> {
    let he = find_bytes(buf, b"\r\n\r\n")?;
    if buf.len() < 12 {
        return None;
    }
    let status = std::str::from_utf8(&buf[9..12]).ok()?.parse::<u16>().ok()?;
    let mut cl = 0usize;
    for l in buf[..he].split(|&b| b == b'\n').skip(1) {
        let l = if l.last() == Some(&b'\r') { &l[..l.len() - 1] } else { l };
        if let Some(c) = l.iter().position(|&b| b == b':') {
            let name = &l[..c];
            if name.eq_ignore_ascii_case(b"content-length") {
                let v = &l[c + 1..];
                let v = std::str::from_utf8(v).ok()?.trim();
                cl = v.parse::<usize>().ok()?;
            }
        }
    }
    let bs = he + 4;
    let be = bs + cl;
    if buf.len() < be {
        return None;
    }
    Some((status, bs, be))
}

fn json_str_field<'a>(body: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let mut pat = Vec::with_capacity(key.len() + 4);
    pat.extend_from_slice(b"\"");
    pat.extend_from_slice(key);
    pat.extend_from_slice(b"\":\"");
    let p = find_bytes(body, &pat)?;
    let s = p + pat.len();
    let rest = &body[s..];
    let e = rest.iter().position(|&c| c == b'"')?;
    Some(&rest[..e])
}

fn json_u32_field(body: &[u8], key: &[u8]) -> Option<u32> {
    let mut pat = Vec::with_capacity(key.len() + 3);
    pat.extend_from_slice(b"\"");
    pat.extend_from_slice(key);
    pat.extend_from_slice(b"\":");
    let p = find_bytes(body, &pat)?;
    let rest = &body[p + pat.len()..];
    let mut n: u32 = 0;
    let mut any = false;
    for &c in rest {
        if c.is_ascii_digit() {
            n = n.checked_mul(10)?.checked_add((c - b'0') as u32)?;
            any = true;
        } else {
            break;
        }
    }
    if any { Some(n) } else { None }
}

// ---------- worker ----------
struct Worker<'a> {
    tid: u32,
    epfd: i32,
    cfg: Cfg,
    stats: &'a Stats,
    clients: Vec<LC>,
    rbuf: Vec<u8>,
    last_scan: u32,
    scan_no: u32,
    rng: u64,
    b64: Vec<u8>,
}

impl<'a> Worker<'a> {
    fn new(
        tid: u32,
        wait_range: (u32, u32),
        chat_range: (u32, u32),
        global_range: (u32, u32),
        cfg: Cfg,
        stats: &'a Stats,
    ) -> Self {
        let n = ((wait_range.1 - wait_range.0) + (chat_range.1 - chat_range.0) + (global_range.1 - global_range.0)) as usize;
        // base64 of 228 bytes (nonce 12 + 200 text + tag 16), 304 chars.
        let mut b64 = Vec::with_capacity(304);
        for _ in 0..76 {
            b64.extend_from_slice(b"QUFB");
        }
        let epfd = unsafe { epoll_create1(EPOLL_CLOEXEC) };
        let mut w = Worker {
            tid,
            epfd,
            cfg,
            stats,
            clients: vec![LC::default(); n],
            rbuf: vec![0u8; n * RBUF],
            last_scan: 0,
            scan_no: 0,
            rng: 0x1234_5678_9abc_def0u64 ^ ((tid as u64 + 1) << 32) ^ 0x9e37_79b9_7f4a_7c15,
            b64,
        };
        let now = now_ms();
        let mut id = 0u32;
        for _ in wait_range.0..wait_range.1 {
            w.clients[id as usize].role = ROLE_WAIT;
            w.regen(id);
            let d = (w.rnd() % cfg.poll_ms.max(1) as u64) as u32;
            w.sched(id, now.wrapping_add(d), now);
            id += 1;
        }
        for ci in chat_range.0..chat_range.1 {
            w.clients[id as usize].role = ROLE_CHAT;
            w.clients[id as usize].sender = ci % 2 == 0;
            w.regen(id);
            let d = (w.rnd() % 1000) as u32;
            w.sched(id, now.wrapping_add(d), now);
            id += 1;
        }
        for _ in global_range.0..global_range.1 {
            w.clients[id as usize].role = ROLE_GLOBAL;
            w.regen(id);
            let d = (w.rnd() % cfg.gpoll_ms.max(1) as u64) as u32;
            w.sched(id, now.wrapping_add(d), now);
            id += 1;
        }
        w
    }

    fn rnd(&mut self) -> u64 {
        self.rng = self.rng.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn rnd16(&mut self) -> [u8; 16] {
        let a = self.rnd().to_le_bytes();
        let b = self.rnd().to_le_bytes();
        let mut o = [0u8; 16];
        o[..8].copy_from_slice(&a);
        o[8..].copy_from_slice(&b);
        o
    }

    fn regen(&mut self, id: u32) {
        let gval = self.clients[id as usize].gval.wrapping_add(1);
        let mut r = self.rnd16();
        let s = self.rnd16();
        let mut k = [0u8; 65];
        k[0] = 4;
        let a = self.rnd16();
        let b = self.rnd16();
        let c = self.rnd16();
        k[1..17].copy_from_slice(&a);
        k[17..33].copy_from_slice(&b);
        k[33..49].copy_from_slice(&c);
        let d = self.rnd16();
        k[49..65].copy_from_slice(&d);
        // Make r unique per (thread, client, generation) so tokens never collide.
        r[0..4].copy_from_slice(&(id ^ 0x5bd1_e995).to_le_bytes());
        r[4..8].copy_from_slice(&self.tid.to_le_bytes());
        r[8..12].copy_from_slice(&gval.to_le_bytes());
        let cl = &mut self.clients[id as usize];
        cl.r = r;
        cl.s = s;
        cl.k = k;
        cl.gval = gval;
        cl.in_chat = false;
        cl.next_is_leave = false;
    }

    fn close_fd(&mut self, id: u32) {
        let c = &mut self.clients[id as usize];
        if c.fd >= 0 {
            unsafe {
                close(c.fd);
            }
            c.fd = -1;
        }
    }

    fn sched(&mut self, id: u32, when: u32, now: u32) {
        let t = if due(now, when) { now } else { when };
        let c = &mut self.clients[id as usize];
        c.state = ST_IDLE;
        c.timer = t;
    }

    fn retry(&mut self, id: u32, now: u32, delay: u32) {
        self.sched(id, now.wrapping_add(delay), now);
    }

    fn leave_chat(&mut self, id: u32, now: u32) {
        self.regen(id);
        let d = (self.rnd() % self.cfg.poll_ms.max(1) as u64) as u32 + 50;
        self.sched(id, now.wrapping_add(d), now);
    }

    fn start_action(&mut self, id: u32, now: u32) {
        let c = &mut self.clients[id as usize];
        let req = if c.next_is_leave {
            c.next_is_leave = false;
            REQ_LEAVE
        } else if c.role == ROLE_WAIT {
            REQ_WAIT
        } else if c.role == ROLE_GLOBAL {
            REQ_GGET
        } else if !c.in_chat {
            REQ_WAIT
        } else if due(now, c.next_send) {
            REQ_SEND
        } else {
            REQ_RECV
        };
        c.req = req;
        let fd = unsafe { socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
        if fd < 0 {
            self.retry(id, now, 1000);
            return;
        }
        let r = unsafe { connect(fd, &self.cfg.addr, size_of::<sockaddr_in>() as socklen_t) };
        if r == 0 {
            self.connected(id, fd, now, false);
        } else {
            let e = errno();
            if e == EINPROGRESS {
                let c = &mut self.clients[id as usize];
                c.fd = fd;
                c.state = ST_CONNECT;
                c.deadline = now.wrapping_add(5000);
                let mut ev = epoll_event { events: EPOLLOUT | EPOLLIN | EPOLLRDHUP, data: id as u64 + 1 };
                unsafe {
                    epoll_ctl(self.epfd, EPOLL_CTL_ADD, fd, &mut ev);
                }
            } else {
                unsafe {
                    close(fd);
                }
                let d = 500 + (self.rnd() % 1000) as u32;
                self.retry(id, now, d);
            }
        }
    }

    fn connected(&mut self, id: u32, fd: i32, now: u32, registered: bool) {
        let mut buf = [0u8; 800];
        let len = self.build_req(id, &mut buf);
        let r = unsafe { send(fd, buf.as_ptr(), len, MSG_NOSIGNAL) };
        if r == len as isize {
            self.stats.connects.fetch_add(1, Ordering::Relaxed);
            let c = &mut self.clients[id as usize];
            c.fd = fd;
            c.rlen = 0;
            c.state = ST_RESP;
            c.deadline = now.wrapping_add(if c.req == REQ_RECV { 28_000 } else { 6_000 });
            let mut ev = epoll_event { events: EPOLLIN | EPOLLRDHUP, data: id as u64 + 1 };
            let op = if registered { EPOLL_CTL_MOD } else { EPOLL_CTL_ADD };
            unsafe {
                epoll_ctl(self.epfd, op, fd, &mut ev);
            }
        } else {
            unsafe {
                close(fd);
            }
            self.retry(id, now, 500);
        }
    }

    fn build_req(&mut self, id: u32, out: &mut [u8; 800]) -> usize {
        let (req, r, s, k, peer_s, g_init, since) = {
            let c = &self.clients[id as usize];
            (c.req, c.r, c.s, c.k, c.peer_s, c.g_init, c.since)
        };
        let b64 = &self.b64;
        let mut head = [0u8; 160];
        let mut hl = 0usize;
        if req == REQ_GGET {
            if g_init {
                put(&mut head, &mut hl, b"GET /global?since=");
                hl += write_u32(&mut head[hl..], since);
                put(&mut head, &mut hl, b" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            } else {
                put(&mut head, &mut hl, b"GET /global HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            }
            out[..hl].copy_from_slice(&head[..hl]);
            return hl;
        }
        let mut body = [0u8; 640];
        let mut bl = 0usize;
        let path: &[u8];
        match req {
            REQ_WAIT => {
                put(&mut body, &mut bl, b"{\"r\":\"");
                bl += hex_encode(&r, &mut body[bl..]);
                put(&mut body, &mut bl, b"\",\"s\":\"");
                bl += hex_encode(&s, &mut body[bl..]);
                put(&mut body, &mut bl, b"\",\"k\":\"");
                bl += hex_encode(&k, &mut body[bl..]);
                put(&mut body, &mut bl, b"\"}");
                path = b"/wait";
            }
            REQ_SEND => {
                put(&mut body, &mut bl, b"{\"to\":\"");
                bl += hex_encode(&peer_s, &mut body[bl..]);
                put(&mut body, &mut bl, b"\",\"m\":\"");
                put(&mut body, &mut bl, b64);
                put(&mut body, &mut bl, b"\"}");
                path = b"/send";
            }
            REQ_RECV => {
                put(&mut body, &mut bl, b"{\"r\":\"");
                bl += hex_encode(&r, &mut body[bl..]);
                put(&mut body, &mut bl, b"\"}");
                path = b"/recv";
            }
            _ => {
                put(&mut body, &mut bl, b"{\"r\":\"");
                bl += hex_encode(&r, &mut body[bl..]);
                put(&mut body, &mut bl, b"\"}");
                path = b"/leave";
            }
        }
        put(&mut head, &mut hl, b"POST ");
        put(&mut head, &mut hl, path);
        put(&mut head, &mut hl, b" HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: ");
        hl += write_u32(&mut head[hl..], bl as u32);
        put(&mut head, &mut hl, b"\r\n\r\n");
        out[..hl].copy_from_slice(&head[..hl]);
        out[hl..hl + bl].copy_from_slice(&body[..bl]);
        hl + bl
    }

    fn on_event(&mut self, id: u32, ev: u32, now: u32) {
        let (state, fd) = {
            let c = &self.clients[id as usize];
            (c.state, c.fd)
        };
        if fd < 0 {
            return;
        }
        if state == ST_CONNECT {
            let mut err: i32 = 0;
            let mut l: socklen_t = 4;
            unsafe {
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &mut err as *mut i32 as *mut u8, &mut l);
            }
            if err == 0 && ev & (EPOLLERR | EPOLLHUP) == 0 {
                self.connected(id, fd, now, true);
            } else {
                self.close_fd(id);
                let d = 500 + (self.rnd() % 1000) as u32;
                self.retry(id, now, d);
            }
            return;
        }
        if state != ST_RESP {
            return;
        }
        let mut eof = false;
        let mut ioerr = false;
        loop {
            let rlen = self.clients[id as usize].rlen as usize;
            if rlen >= RBUF {
                break;
            }
            let n = unsafe { recv(fd, self.rbuf[rlen..].as_mut_ptr(), RBUF - rlen, 0) };
            if n > 0 {
                self.clients[id as usize].rlen = (rlen + n as usize) as u16;
                continue;
            }
            if n == 0 {
                eof = true;
                break;
            }
            let e = errno();
            if e == EAGAIN || e == EINTR {
                break;
            }
            ioerr = true;
            break;
        }
        let req = self.clients[id as usize].req;
        let rlen = self.clients[id as usize].rlen as usize;
        if let Some((status, bs, be)) = parse_resp(&self.rbuf[..rlen]) {
            self.stats.reqs.fetch_add(1, Ordering::Relaxed);
            match status {
                200 => self.stats.ok200.fetch_add(1, Ordering::Relaxed),
                204 => self.stats.ok204.fetch_add(1, Ordering::Relaxed),
                400 => self.stats.s400.fetch_add(1, Ordering::Relaxed),
                410 => self.stats.s410.fetch_add(1, Ordering::Relaxed),
                429 => self.stats.s429.fetch_add(1, Ordering::Relaxed),
                503 => self.stats.s503.fetch_add(1, Ordering::Relaxed),
                _ => self.stats.other.fetch_add(1, Ordering::Relaxed),
            };
            self.stats.bytes.fetch_add(rlen as u64, Ordering::Relaxed);
            let mut body = [0u8; 1400];
            let blen = (be - bs).min(body.len());
            body[..blen].copy_from_slice(&self.rbuf[bs..bs + blen]);
            self.close_fd(id);
            self.on_response(id, req, status, &body[..blen], now);
        } else if eof || ioerr || (ev & (EPOLLRDHUP | EPOLLHUP | EPOLLERR) != 0) || due(now, self.clients[id as usize].deadline) {
            self.stats.net_err.fetch_add(1, Ordering::Relaxed);
            self.close_fd(id);
            self.on_net_err(id, req, now);
        }
    }

    fn on_response(&mut self, id: u32, req: u8, status: u16, body: &[u8], now: u32) {
        let (role, sender, poll_ms, msg_ms, gpoll_ms) = {
            let c = &self.clients[id as usize];
            (c.role, c.sender, self.cfg.poll_ms, self.cfg.msg_ms, self.cfg.gpoll_ms)
        };
        match req {
            REQ_WAIT => {
                if status == 200 {
                    if role == ROLE_CHAT {
                        let ps = json_str_field(body, b"s").and_then(|v| {
                            let mut out = [0u8; 16];
                            if hex_decode(v, &mut out) { Some(out) } else { None }
                        });
                        if let Some(ps) = ps {
                            self.stats.matches.fetch_add(1, Ordering::Relaxed);
                            {
                                let c = &mut self.clients[id as usize];
                                c.peer_s = ps;
                                c.in_chat = true;
                                c.next_send = if c.sender { now } else { now.wrapping_add(msg_ms) };
                            }
                            self.sched(id, now, now);
                        } else {
                            self.retry(id, now, 1000);
                        }
                    } else {
                        self.clients[id as usize].next_is_leave = true;
                        self.sched(id, now, now);
                    }
                } else if status == 204 {
                    let d = poll_ms + (self.rnd() % (poll_ms as u64 / 2 + 1)) as u32;
                    self.sched(id, now.wrapping_add(d), now);
                } else if status == 410 || status == 400 {
                    self.regen(id);
                    let d = 50 + (self.rnd() % 500) as u32;
                    self.sched(id, now.wrapping_add(d), now);
                } else if status == 429 || status == 503 {
                    let d = 3000 + (self.rnd() % 2000) as u32;
                    self.sched(id, now.wrapping_add(d), now);
                } else {
                    self.retry(id, now, 1000);
                }
                let _ = sender;
            }
            REQ_LEAVE => {
                self.regen(id);
                let d = (self.rnd() % 300) as u32;
                self.sched(id, now.wrapping_add(d), now);
            }
            REQ_RECV => {
                if status == 200 && find_bytes(body, b"left").is_some() {
                    self.leave_chat(id, now);
                } else if status == 200 || status == 204 {
                    self.sched(id, now, now);
                } else if status == 410 {
                    self.leave_chat(id, now);
                } else if status == 429 || status == 503 {
                    let d = 2000 + (self.rnd() % 1000) as u32;
                    self.sched(id, now.wrapping_add(d), now);
                } else {
                    self.retry(id, now, 1500);
                }
            }
            REQ_SEND => {
                if status == 204 {
                    let c = &mut self.clients[id as usize];
                    c.next_send = now.wrapping_add(msg_ms);
                    self.sched(id, now, now);
                } else if status == 429 {
                    let c = &mut self.clients[id as usize];
                    c.next_send = now.wrapping_add(1500);
                    self.sched(id, now, now);
                } else if status == 410 {
                    self.leave_chat(id, now);
                } else if status == 503 {
                    let c = &mut self.clients[id as usize];
                    c.next_send = now.wrapping_add(2000);
                    self.sched(id, now, now);
                } else {
                    let c = &mut self.clients[id as usize];
                    c.next_send = now.wrapping_add(2000);
                    self.sched(id, now.wrapping_add(1000), now);
                }
            }
            REQ_GGET => {
                if status == 200 {
                    let h = json_u32_field(body, b"h").unwrap_or(0);
                    {
                        let c = &mut self.clients[id as usize];
                        c.since = h;
                        c.g_init = true;
                    }
                    let d = gpoll_ms + (self.rnd() % (gpoll_ms as u64 / 2 + 1)) as u32;
                    self.sched(id, now.wrapping_add(d), now);
                } else if status == 429 || status == 503 {
                    let d = 3000 + (self.rnd() % 2000) as u32;
                    self.sched(id, now.wrapping_add(d), now);
                } else {
                    self.retry(id, now, 3000);
                }
            }
            _ => self.retry(id, now, 1000),
        }
    }

    fn on_net_err(&mut self, id: u32, req: u8, now: u32) {
        let poll_ms = self.cfg.poll_ms;
        match req {
            REQ_WAIT => {
                let d = 1000 + (self.rnd() % 1000) as u32;
                self.retry(id, now, d);
            }
            REQ_LEAVE => {
                self.regen(id);
                let d = 200 + (self.rnd() % 500) as u32;
                self.retry(id, now, d);
            }
            REQ_RECV => {
                let d = 1000 + (self.rnd() % 1000) as u32;
                self.retry(id, now, d);
            }
            REQ_SEND => {
                self.clients[id as usize].next_send = now.wrapping_add(2000);
                self.retry(id, now, 2000);
            }
            REQ_GGET => self.retry(id, now, 3000),
            _ => {
                let d = 1000 + (self.rnd() % (poll_ms.max(1) as u64)) as u32;
                self.retry(id, now, d);
            }
        }
    }

    fn run(&mut self, start: u32, dur_ms: u32) -> u32 {
        let mut evs = [epoll_event { events: 0, data: 0 }; 1024];
        loop {
            let now = now_ms();
            if now.wrapping_sub(start) >= dur_ms {
                break;
            }
            let n = unsafe { epoll_wait(self.epfd, evs.as_mut_ptr(), evs.len() as i32, 5) };
            let t = now_ms();
            if n > 0 {
                for i in 0..n as usize {
                    let id = (evs[i].data - 1) as u32;
                    if id < self.clients.len() as u32 {
                        self.on_event(id, evs[i].events, t);
                    }
                }
            }
            let t = now_ms();
            if t.wrapping_sub(self.last_scan) >= 10 || t.wrapping_sub(self.last_scan) >= 0x8000_0000 {
                self.last_scan = t;
                self.scan_no = self.scan_no.wrapping_add(1);
                let ncl = self.clients.len() as u32;
                let off = if ncl > 0 { (self.scan_no.wrapping_mul(2654435761) >> 8) % ncl } else { 0 };
                let mut budget = self.cfg.budget;
                for k in 0..ncl {
                    let id = (k + off) % ncl;
                    let (state, timer, deadline) = {
                        let c = &self.clients[id as usize];
                        (c.state, c.timer, c.deadline)
                    };
                    if state == ST_IDLE {
                        if due(t, timer) && budget > 0 {
                            budget -= 1;
                            self.start_action(id, t);
                        }
                    } else if due(t, deadline) && (state == ST_CONNECT || state == ST_RESP) {
                        // Connect or response timeout: deadlines are checked here, not only on events.
                        let req = self.clients[id as usize].req;
                        self.stats.net_err.fetch_add(1, Ordering::Relaxed);
                        self.close_fd(id);
                        if state == ST_CONNECT {
                            let d = 200 + (self.rnd() % 800) as u32;
                            self.retry(id, t, d);
                        } else {
                            self.on_net_err(id, req, t);
                        }
                    }
                }
            }
        }
        // Cleanup.
        for i in 0..self.clients.len() {
            if self.clients[i].fd >= 0 {
                unsafe {
                    close(self.clients[i].fd);
                }
                self.clients[i].fd = -1;
            }
        }
        now_ms().wrapping_sub(start)
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut ip = [127u8, 0, 0, 1];
    let mut port: u16 = 8090;
    let mut n_wait: u32 = 0;
    let mut n_chat: u32 = 0;
    let mut n_global: u32 = 0;
    let mut poll_ms: u32 = 4000;
    let mut msg_ms: u32 = 2000;
    let mut gpoll_ms: u32 = 4000;
    let mut dur_s: u32 = 15;
    let mut threads: u32 = 1;
    let mut budget: u32 = 32;
    let mut i = 1;
    while i < args.len() {
        let key = args[i].as_str();
        let val = args.get(i + 1).cloned().unwrap_or_default();
        match key {
            "--addr" => {
                if let Some((a, p)) = val.rsplit_once(':') {
                    let oct: Vec<u8> = a.split('.').filter_map(|x| x.parse().ok()).collect();
                    if oct.len() == 4 {
                        ip = [oct[0], oct[1], oct[2], oct[3]];
                    }
                    if let Ok(pn) = p.parse() {
                        port = pn;
                    }
                }
                i += 1;
            }
            "--wait" => {
                n_wait = val.parse().unwrap_or(0);
                i += 1;
            }
            "--chat" => {
                n_chat = val.parse().unwrap_or(0);
                i += 1;
            }
            "--global" => {
                n_global = val.parse().unwrap_or(0);
                i += 1;
            }
            "--poll-ms" => {
                poll_ms = val.parse().unwrap_or(poll_ms);
                i += 1;
            }
            "--msg-ms" => {
                msg_ms = val.parse().unwrap_or(msg_ms);
                i += 1;
            }
            "--global-ms" => {
                gpoll_ms = val.parse().unwrap_or(gpoll_ms);
                i += 1;
            }
            "--duration" => {
                dur_s = val.parse().unwrap_or(dur_s);
                i += 1;
            }
            "--threads" => {
                threads = val.parse::<u32>().unwrap_or(1).clamp(1, 32);
                i += 1;
            }
            "--budget" => {
                budget = val.parse::<u32>().unwrap_or(32).clamp(1, 4096);
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    if n_chat % 2 != 0 {
        n_chat += 1;
    }
    let threads = threads.max(1).min(n_wait.max(n_chat).max(n_global).max(1));
    let cfg = Cfg { addr: make_addr(ip, port), poll_ms, msg_ms, gpoll_ms, budget };
    let stats = Arc::new(Stats::default());
    let start = now_ms();
    let dur_ms = dur_s * 1000 + 1;
    let mut handles = Vec::new();
    for t in 0..threads {
        let part = |n: u32| -> (u32, u32) {
            let a = (n as u64 * t as u64 / threads as u64) as u32;
            let b = (n as u64 * (t as u64 + 1) / threads as u64) as u32;
            (a, b)
        };
        let wr = part(n_wait);
        let cr = part(n_chat);
        let gr = part(n_global);
        let st = stats.clone();
        handles.push(std::thread::spawn(move || {
            let mut w = Worker::new(t, wr, cr, gr, cfg, &st);
            w.run(start, dur_ms)
        }));
    }
    let mut elapsed = 0u32;
    for h in handles {
        if let Ok(e) = h.join() {
            elapsed = elapsed.max(e);
        }
    }
    let el_s = (elapsed.max(1) as f64) / 1000.0;
    let r = |a: &AtomicU64| a.load(Ordering::Relaxed);
    let reqs = r(&stats.reqs);
    println!(
        "loadgen: wait={} chat={} global={} threads={} elapsed={:.2}s",
        n_wait, n_chat, n_global, threads, el_s
    );
    println!(
        "requests={} req/s={:.0} connects={} conn/s={:.0} bytes={} ({:.1} MB/s)",
        reqs,
        reqs as f64 / el_s,
        r(&stats.connects),
        r(&stats.connects) as f64 / el_s,
        r(&stats.bytes),
        r(&stats.bytes) as f64 / el_s / 1e6
    );
    println!(
        "status: 200={} 204={} 400={} 410={} 429={} 503={} other={} matches={} net_err={}",
        r(&stats.ok200),
        r(&stats.ok204),
        r(&stats.s400),
        r(&stats.s410),
        r(&stats.s429),
        r(&stats.s503),
        r(&stats.other),
        r(&stats.matches),
        r(&stats.net_err)
    );
}
