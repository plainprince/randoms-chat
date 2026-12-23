// Session-light random chat server. std + raw Linux syscalls, no crates.
// See ARCHITECTURE.md for the design and the budget.

use randoms_chat_challenge::sys::*;
use std::io::Write as _;
use std::mem::size_of;

// ---------- pool sizes (fixed at startup) ----------
const MAX_CONNS_CAP: usize = 300_000;
const N_QUEUE: usize = 1_050_000;
const N_MAILBOX: usize = 300_000;
const N_MSG: usize = 65_536;
const N_OUT: usize = 4_096;
const OUT_SIZE: usize = 1_536;
const N_RL: usize = 65_536;
const HT_BITS: usize = 21;
const HT_SIZE: usize = 1 << HT_BITS;
const GLOBAL_CAP: usize = 128;
const MAX_PAYLOAD: usize = 240;
const GLOBAL_MAX_TEXT: usize = 256;
const GLOBAL_NAME_MAX: usize = 24;
const MAX_BODY: usize = 1_024;
const MAX_HEAD: usize = 2_048;
const MBX_MAX_MSGS: u8 = 8;
const MBX_MAX_BYTES: usize = 2_048;

// ---------- timeouts (ms); all time checks use wrapping diffs ----------
const Q_TTL: u32 = 20_000;
const MBX_TTL: u32 = 60_000;
const POLL_MS: u32 = 20_000;
const DRAIN_MS: u32 = 2_000;
const READ_MS: u32 = 5_000;
const WRITE_MS: u32 = 10_000;

// ---------- small constants ----------
const NONE: u32 = u32::MAX;
const STATIC_FLAG: u32 = 0x8000_0000;
const ST_FREE: u8 = 0;
const ST_READ: u8 = 1;
const ST_WRITE: u8 = 2;
const ST_DRAIN: u8 = 3;
const ST_PARKED: u8 = 4;
const EV_IN: u8 = 1;
const EV_OUT: u8 = 2;
const Q_FREE: u8 = 0;
const Q_QUEUED: u8 = 1;
const Q_READY: u8 = 2;

// ---------- fixed responses ----------
const RESP_204: &[u8] = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n";
const RESP_400: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const RESP_404: &[u8] = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const RESP_410: &[u8] = b"HTTP/1.1 410 Gone\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const RESP_429: &[u8] = b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const RESP_503: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 5\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const RESP_LEFT: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 10\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n{\"left\":1}";

// ---------- static files (embedded, served with a strict CSP) ----------
const F_INDEX: &[u8] = include_bytes!("web/index.html");
const F_JS: &[u8] = include_bytes!("web/app.js");
const F_CSS: &[u8] = include_bytes!("web/style.css");

fn build_static() -> Vec<Vec<u8>> {
    let files: [(&[u8], &str); 3] = [
        (F_INDEX, "text/html; charset=utf-8"),
        (F_JS, "text/javascript; charset=utf-8"),
        (F_CSS, "text/css; charset=utf-8"),
    ];
    files
        .iter()
        .map(|(body, ct)| {
            let mut v = Vec::new();
            v.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Type: ");
            v.extend_from_slice(ct.as_bytes());
            v.extend_from_slice(b"\r\nContent-Length: ");
            v.extend_from_slice(body.len().to_string().as_bytes());
            v.extend_from_slice(b"\r\nCache-Control: no-store\r\nConnection: close\r\n");
            v.extend_from_slice(b"Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'\r\n");
            v.extend_from_slice(b"X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n\r\n");
            v.extend_from_slice(body);
            v
        })
        .collect()
}

// ---------- pools ----------
#[derive(Clone, Copy)]
struct Conn {
    fd: i32,
    state: u8,
    events: u8,
    side: u8,
    _pad: u8,
    out_slot: u32,
    out_off: u32,
    out_len: u16,
    _pad2: u16,
    deadline: u32,
    start: u32,
    mailbox: u32,
    ip: u32,
}
impl Default for Conn {
    fn default() -> Self {
        Conn {
            fd: -1,
            state: ST_FREE,
            events: 0,
            side: 0,
            _pad: 0,
            out_slot: NONE,
            out_off: 0,
            out_len: 0,
            _pad2: 0,
            deadline: 0,
            start: 0,
            mailbox: NONE,
            ip: 0,
        }
    }
}

#[derive(Clone, Copy)]
struct QEntry {
    r: [u8; 16],
    s: [u8; 16],
    k: [u8; 65],
    last_seen: u32,
    mailbox: u32,
    state: u8,
    side: u8,
    _pad: [u8; 2],
}
impl Default for QEntry {
    fn default() -> Self {
        QEntry { r: [0; 16], s: [0; 16], k: [0; 65], last_seen: 0, mailbox: NONE, state: Q_FREE, side: 0, _pad: [0; 2] }
    }
}

#[derive(Clone, Copy)]
struct Mailbox {
    r: [[u8; 16]; 2],
    s: [[u8; 16]; 2],
    k: [[u8; 65]; 2],
    pending: [u32; 2],
    ready_q: [u32; 2],
    head: u32,
    tail: u32,
    last_used: u32,
    token_ms: u32,
    tokens: u16,
    bytes: u16,
    n_msgs: u8,
    used: bool,
    lru_prev: u32,
    lru_next: u32,
}
impl Default for Mailbox {
    fn default() -> Self {
        Mailbox {
            r: [[0; 16]; 2],
            s: [[0; 16]; 2],
            k: [[0; 65]; 2],
            pending: [0; 2],
            ready_q: [NONE; 2],
            head: NONE,
            tail: NONE,
            last_used: 0,
            token_ms: 0,
            tokens: 0,
            bytes: 0,
            n_msgs: 0,
            used: false,
            lru_prev: NONE,
            lru_next: NONE,
        }
    }
}

#[derive(Clone, Copy)]
struct Msg {
    next: u32,
    len: u16,
    _pad: u16,
    data: [u8; 256],
}
impl Default for Msg {
    fn default() -> Self {
        Msg { next: NONE, len: 0, _pad: 0, data: [0; 256] }
    }
}

#[derive(Clone, Copy)]
struct GMsg {
    seq: u32,
    len: u16,
    nlen: u8,
    _pad: u8,
    name: [u8; GLOBAL_NAME_MAX],
    text: [u8; GLOBAL_MAX_TEXT],
}
impl Default for GMsg {
    fn default() -> Self {
        GMsg { seq: 0, len: 0, nlen: 0, _pad: 0, name: [0; GLOBAL_NAME_MAX], text: [0; GLOBAL_MAX_TEXT] }
    }
}

#[derive(Clone, Copy)]
struct RlBucket {
    key: u32,
    last: u32,
    tokens: u32,
}
impl Default for RlBucket {
    fn default() -> Self {
        RlBucket { key: 0, last: 0, tokens: 0 }
    }
}

const IP_BUCKET_CAP: u32 = 120_000; // 120 requests burst
const IP_REFILL_PER_MS: u32 = 30; // 30 requests per second
const MBX_BUCKET_CAP: u16 = 10_000; // 10 messages burst
const MBX_REFILL_PER_MS: u32 = 5; // 5 messages per second
const ONE_REQ: u32 = 1_000;
const ONE_MSG: u16 = 1_000;
const GLOBAL_PER_SEC: u32 = 25;

// ---------- counters ----------
#[derive(Default)]
struct Counters {
    req: u64,
    r200: u64,
    r204: u64,
    r400: u64,
    r410: u64,
    r429: u64,
    r5xx: u64,
    matches: u64,
    sends: u64,
    recv_msgs: u64,
    ggets: u64,
    gposts: u64,
    bytes_out: u64,
    parked_max: u64,
}

// ---------- hash helpers ----------
#[inline]
fn hash16(k: &[u8; 16]) -> u32 {
    let a = u64::from_le_bytes([k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7]]);
    let b = u64::from_le_bytes([k[8], k[9], k[10], k[11], k[12], k[13], k[14], k[15]]);
    let mut h = a ^ b.rotate_left(32) ^ 0x9e37_79b9_7f4a_7c15;
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 31;
    (h as u32) | 1
}

// Open addressing, linear probing, backward-shift delete.
// Slot layout: high 32 bits = hash (never 0), low 32 bits = id + 1. Zero means empty.
fn ht_find(slots: &[u64], h: u32, eq: impl Fn(u32) -> bool) -> Option<(usize, u32)> {
    let mask = slots.len() - 1;
    let mut i = (h as usize) & mask;
    loop {
        let s = slots[i];
        if s == 0 {
            return None;
        }
        if (s >> 32) as u32 == h {
            let id = (s as u32) - 1;
            if eq(id) {
                return Some((i, id));
            }
        }
        i = (i + 1) & mask;
    }
}

fn ht_insert(slots: &mut [u64], h: u32, id: u32) -> bool {
    let mask = slots.len() - 1;
    let mut i = (h as usize) & mask;
    for _ in 0..512 {
        if slots[i] == 0 {
            slots[i] = ((h as u64) << 32) | (id as u64 + 1);
            return true;
        }
        i = (i + 1) & mask;
    }
    false
}

fn ht_remove(slots: &mut [u64], h: u32, id: u32) {
    let mask = slots.len() - 1;
    let mut i = (h as usize) & mask;
    loop {
        let s = slots[i];
        if s == 0 {
            return;
        }
        if (s >> 32) as u32 == h && (s as u32) == id + 1 {
            break;
        }
        i = (i + 1) & mask;
    }
    let mut hole = i;
    let mut cur = (i + 1) & mask;
    loop {
        let s = slots[cur];
        if s == 0 {
            slots[hole] = 0;
            return;
        }
        let ideal = ((s >> 32) as usize) & mask;
        if cur.wrapping_sub(ideal) & mask >= cur.wrapping_sub(hole) & mask {
            slots[hole] = s;
            hole = cur;
        }
        cur = (cur + 1) & mask;
    }
}

#[derive(Clone, Copy, PartialEq)]
enum MbKey {
    R,
    S,
}

// ---------- byte and text helpers ----------
fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}
fn strip_cr(l: &[u8]) -> &[u8] {
    if l.last() == Some(&b'\r') { &l[..l.len() - 1] } else { l }
}
fn trim_ws(mut v: &[u8]) -> &[u8] {
    while let Some((&b' ', rest)) = v.split_first() {
        v = rest;
    }
    while let Some((&b' ', rest)) = v.split_last() {
        v = rest;
    }
    v
}
fn eq_ci(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.to_ascii_lowercase() == y.to_ascii_lowercase())
}
fn starts_ci(a: &[u8], b: &[u8]) -> bool {
    a.len() >= b.len() && a[..b.len()].iter().zip(b).all(|(x, y)| x.to_ascii_lowercase() == y.to_ascii_lowercase())
}
fn parse_u32(v: &[u8]) -> Option<u32> {
    if v.is_empty() || v.len() > 10 {
        return None;
    }
    let mut n: u32 = 0;
    for &c in v {
        if !c.is_ascii_digit() {
            return None;
        }
        n = n.checked_mul(10)?.checked_add((c - b'0') as u32)?;
    }
    Some(n)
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
fn put(dst: &mut [u8], o: &mut usize, s: &[u8]) {
    let n = s.len();
    dst[*o..*o + n].copy_from_slice(s);
    *o += n;
}
fn hex_encode(src: &[u8], dst: &mut [u8]) -> usize {
    const H: &[u8; 16] = b"0123456789abcdef";
    for (i, &b) in src.iter().enumerate() {
        dst[i * 2] = H[(b >> 4) as usize];
        dst[i * 2 + 1] = H[(b & 15) as usize];
    }
    src.len() * 2
}
fn hex_decode(src: &[u8], dst: &mut [u8]) -> Option<usize> {
    if src.len() % 2 != 0 || src.len() / 2 > dst.len() {
        return None;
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
        dst[i] = (v(src[i * 2])? << 4) | v(src[i * 2 + 1])?;
    }
    Some(src.len() / 2)
}
fn b64v(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}
fn b64_decode(src: &[u8], dst: &mut [u8]) -> Option<usize> {
    if src.is_empty() || src.len() % 4 != 0 {
        return None;
    }
    let mut o = 0usize;
    let mut i = 0usize;
    while i < src.len() {
        let c0 = b64v(src[i])?;
        let c1 = b64v(src[i + 1])?;
        let p2 = src[i + 2];
        let p3 = src[i + 3];
        if o >= dst.len() {
            return None;
        }
        dst[o] = (c0 << 2) | (c1 >> 4);
        o += 1;
        if p2 != b'=' {
            let c2 = b64v(p2)?;
            if o >= dst.len() {
                return None;
            }
            dst[o] = (c1 << 4) | (c2 >> 2);
            o += 1;
            if p3 != b'=' {
                let c3 = b64v(p3)?;
                if o >= dst.len() {
                    return None;
                }
                dst[o] = (c2 << 6) | c3;
                o += 1;
            } else if i + 4 != src.len() {
                return None;
            }
        } else if p3 != b'=' || i + 4 != src.len() {
            return None;
        }
        i += 4;
    }
    Some(o)
}
fn b64_encode(src: &[u8], dst: &mut [u8]) -> usize {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = 0usize;
    let mut i = 0usize;
    while i < src.len() {
        let b0 = src[i] as u32;
        let b1 = if i + 1 < src.len() { src[i + 1] as u32 } else { 0 };
        let b2 = if i + 2 < src.len() { src[i + 2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        dst[o] = T[((n >> 18) & 63) as usize];
        dst[o + 1] = T[((n >> 12) & 63) as usize];
        dst[o + 2] = if i + 1 < src.len() { T[((n >> 6) & 63) as usize] } else { b'=' };
        dst[o + 3] = if i + 2 < src.len() { T[(n & 63) as usize] } else { b'=' };
        o += 4;
        i += 3;
    }
    o
}

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

/// Read one string field from a flat JSON object. Supports \" \\ \/ \b \f \n \r \t.
fn json_string_field(body: &[u8], key: &str, out: &mut [u8]) -> Option<usize> {
    let mut i = skip_ws(body, 0);
    if body.get(i) != Some(&b'{') {
        return None;
    }
    i += 1;
    loop {
        i = skip_ws(body, i);
        if body.get(i) == Some(&b'}') || i >= body.len() {
            return None;
        }
        if body[i] != b'"' {
            return None;
        }
        let ks = i + 1;
        let mut j = ks;
        while j < body.len() && body[j] != b'"' {
            j += 1;
        }
        if j >= body.len() {
            return None;
        }
        let name_is_key = &body[ks..j] == key.as_bytes();
        j += 1;
        j = skip_ws(body, j);
        if body.get(j) != Some(&b':') {
            return None;
        }
        j = skip_ws(body, j + 1);
        if body.get(j) != Some(&b'"') {
            return None;
        }
        j += 1;
        let mut o = 0usize;
        let mut closed = false;
        while j < body.len() {
            let c = body[j];
            if c == b'"' {
                j += 1;
                closed = true;
                break;
            }
            let ch: u8;
            if c == b'\\' {
                j += 1;
                let e = *body.get(j)?;
                ch = match e {
                    b'"' => b'"',
                    b'\\' => b'\\',
                    b'/' => b'/',
                    b'b' => 8,
                    b'f' => 12,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    _ => return None,
                };
                j += 1;
            } else if c < 0x20 {
                return None;
            } else {
                ch = c;
                j += 1;
            }
            if name_is_key {
                if o >= out.len() {
                    return None;
                }
                out[o] = ch;
                o += 1;
            }
        }
        if !closed {
            return None;
        }
        if name_is_key {
            return Some(o);
        }
        i = skip_ws(body, j);
        match body.get(i) {
            Some(b',') => i += 1,
            _ => return None,
        }
    }
}

fn json_escape(src: &[u8], dst: &mut [u8]) -> Option<usize> {
    let mut o = 0usize;
    for &c in src {
        if o + 2 > dst.len() {
            return None;
        }
        match c {
            b'"' => {
                dst[o] = b'\\';
                dst[o + 1] = b'"';
                o += 2;
            }
            b'\\' => {
                dst[o] = b'\\';
                dst[o + 1] = b'\\';
                o += 2;
            }
            b'\n' => {
                dst[o] = b'\\';
                dst[o + 1] = b'n';
                o += 2;
            }
            b'\t' => {
                dst[o] = b'\\';
                dst[o + 1] = b't';
                o += 2;
            }
            0x00..=0x1f => return None,
            _ => {
                dst[o] = c;
                o += 1;
            }
        }
    }
    Some(o)
}

/// Valid UTF-8 text with no control characters except tab and newline.
fn clean_text(b: &[u8]) -> bool {
    !b.is_empty() && std::str::from_utf8(b).is_ok() && b.iter().all(|&c| c >= 0x20 || c == b'\n' || c == b'\t')
}

fn json_resp(out: &mut [u8], body: &[u8]) -> usize {
    let prefix = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: ";
    let mut o = 0usize;
    put(out, &mut o, prefix);
    o += write_u32(&mut out[o..], body.len() as u32);
    put(out, &mut o, b"\r\n\r\n");
    put(out, &mut o, body);
    o
}

// ---------- request parsing ----------
struct Req<'a> {
    method: &'a [u8],
    path: &'a [u8],
    query: &'a [u8],
    body: &'a [u8],
    ct_json: bool,
}

fn head_meta(buf: &[u8]) -> Option<(usize, usize)> {
    let he = find_bytes(buf, b"\r\n\r\n")?;
    let mut it = buf[..he].split(|&b| b == b'\n');
    it.next()?;
    let mut cl = 0usize;
    for l in it {
        let l = strip_cr(l);
        if let Some(c) = l.iter().position(|&b| b == b':') {
            if eq_ci(&l[..c], b"content-length") {
                cl = parse_u32(trim_ws(&l[c + 1..]))? as usize;
            }
        }
    }
    Some((he, cl))
}

fn parse_req(buf: &[u8]) -> Option<Req<'_>> {
    let he = find_bytes(buf, b"\r\n\r\n")?;
    let mut it = buf[..he].split(|&b| b == b'\n');
    let line = strip_cr(it.next()?);
    let mut sp = line.split(|&b| b == b' ');
    let method = sp.next()?;
    let target = sp.next()?;
    sp.next()?;
    let (path, query) = match target.iter().position(|&b| b == b'?') {
        Some(q) => (&target[..q], &target[q + 1..]),
        None => (target, &target[target.len()..]),
    };
    let mut cl = 0usize;
    let mut ct_json = false;
    for l in it {
        let l = strip_cr(l);
        if let Some(c) = l.iter().position(|&b| b == b':') {
            let name = &l[..c];
            let val = trim_ws(&l[c + 1..]);
            if eq_ci(name, b"content-length") {
                cl = parse_u32(val)? as usize;
            } else if eq_ci(name, b"content-type") {
                ct_json = starts_ci(val, b"application/json");
            }
        }
    }
    let body = &buf[he + 4..];
    if body.len() < cl {
        return None;
    }
    Some(Req { method, path, query, body: &body[..cl], ct_json })
}

enum MatchRes {
    Waiting,
    Peer([u8; 16], [u8; 65]),
    Busy,
}

// ---------- server ----------
struct Server {
    epfd: i32,
    lfd: i32,
    no_rl: bool,
    static_resp: Vec<Vec<u8>>,
    conns: Vec<Conn>,
    conn_free: Vec<u32>,
    out_blocks: Vec<u8>,
    out_free: Vec<u32>,
    q: Vec<QEntry>,
    q_free: Vec<u32>,
    q_ring: Vec<u32>,
    q_head: usize,
    q_tail: usize,
    q_count: usize,
    qht: Vec<u64>,
    mbx: Vec<Mailbox>,
    mbx_free: Vec<u32>,
    rht: Vec<u64>,
    sht: Vec<u64>,
    msgs: Vec<Msg>,
    msg_free: Vec<u32>,
    gring: Vec<GMsg>,
    lru_head: u32,
    lru_tail: u32,
    g_head: u32,
    g_count: usize,
    iprl: Vec<RlBucket>,
    g_rate_sec: u32,
    g_rate_count: u32,
    c: Counters,
}

impl Server {
    fn new(max_conns: usize, no_rl: bool) -> Self {
        let conns = vec![Conn::default(); max_conns];
        let conn_free: Vec<u32> = (0..max_conns as u32).rev().collect();
        let out_free: Vec<u32> = (0..N_OUT as u32).rev().collect();
        let q_free: Vec<u32> = (0..N_QUEUE as u32).rev().collect();
        let mbx_free: Vec<u32> = (0..N_MAILBOX as u32).rev().collect();
        let msg_free: Vec<u32> = (0..N_MSG as u32).rev().collect();
        Server {
            epfd: -1,
            lfd: -1,
            no_rl,
            static_resp: build_static(),
            conns,
            conn_free,
            out_blocks: vec![0u8; N_OUT * OUT_SIZE],
            out_free,
            q: vec![QEntry::default(); N_QUEUE],
            q_free,
            q_ring: vec![0u32; 2 * N_QUEUE],
            q_head: 0,
            q_tail: 0,
            q_count: 0,
            qht: vec![0u64; HT_SIZE],
            mbx: vec![Mailbox::default(); N_MAILBOX],
            mbx_free,
            rht: vec![0u64; HT_SIZE],
            sht: vec![0u64; HT_SIZE],
            msgs: vec![Msg::default(); N_MSG],
            msg_free,
            lru_head: NONE,
            lru_tail: NONE,
            gring: vec![GMsg::default(); GLOBAL_CAP],
            g_head: 0,
            g_count: 0,
            iprl: vec![RlBucket::default(); N_RL],
            g_rate_sec: u32::MAX,
            g_rate_count: 0,
            c: Counters::default(),
        }
    }

    fn listen(&mut self, ip: [u8; 4], port: u16) -> Result<(), std::io::Error> {
        unsafe {
            let lfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            if lfd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let one: i32 = 1;
            setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one as *const i32 as *const u8, 4);
            setsockopt(lfd, SOL_SOCKET, SO_REUSEPORT, &one as *const i32 as *const u8, 4);
            let addr = make_addr(ip, port);
            if bind(lfd, &addr, size_of::<sockaddr_in>() as socklen_t) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if listen(lfd, 4096) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            let epfd = epoll_create1(EPOLL_CLOEXEC);
            if epfd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut ev = epoll_event { events: EPOLLIN, data: 0 };
            epoll_ctl(epfd, EPOLL_CTL_ADD, lfd, &mut ev);
            self.lfd = lfd;
            self.epfd = epfd;
        }
        Ok(())
    }

    // ---------- epoll helpers ----------
    fn set_events(&mut self, idx: usize, bits: u8) {
        if self.conns[idx].events == bits {
            return;
        }
        self.conns[idx].events = bits;
        let mut ev = epoll_event {
            events: EPOLLRDHUP
                | if bits & EV_IN != 0 { EPOLLIN } else { 0 }
                | if bits & EV_OUT != 0 { EPOLLOUT } else { 0 },
            data: idx as u64 + 1,
        };
        unsafe {
            epoll_ctl(self.epfd, EPOLL_CTL_MOD, self.conns[idx].fd, &mut ev);
        }
    }

    fn free_out(&mut self, slot: u32) {
        if slot != NONE && slot & STATIC_FLAG == 0 {
            self.out_free.push(slot);
        }
    }

    fn close_conn(&mut self, idx: usize) {
        let (fd, state, mailbox, side, slot) =
            { let c = &self.conns[idx]; (c.fd, c.state, c.mailbox, c.side as usize, c.out_slot) };
        if fd < 0 {
            return;
        }
        if state == ST_PARKED {
            let m = mailbox as usize;
            if m < self.mbx.len() && self.mbx[m].used && self.mbx[m].pending[side] == idx as u32 + 1 {
                self.mbx[m].pending[side] = 0;
            }
        }
        if state == ST_WRITE {
            self.free_out(slot);
        }
        unsafe {
            close(fd);
        }
        let c = &mut self.conns[idx];
        c.fd = -1;
        c.state = ST_FREE;
        c.events = 0;
        c.out_slot = NONE;
        self.conn_free.push(idx as u32);
    }

    fn enter_drain(&mut self, idx: usize, now: u32) {
        let had_out = self.conns[idx].events & EV_OUT != 0;
        let c = &mut self.conns[idx];
        c.state = ST_DRAIN;
        c.deadline = now.wrapping_add(DRAIN_MS);
        c.out_slot = NONE;
        if had_out {
            self.set_events(idx, EV_IN);
        }
    }

    fn respond(&mut self, idx: usize, data: &[u8], now: u32) {
        if data.len() >= 12 {
            match &data[9..12] {
                b"200" => self.c.r200 += 1,
                b"204" => self.c.r204 += 1,
                b"400" => self.c.r400 += 1,
                b"410" => self.c.r410 += 1,
                b"429" => self.c.r429 += 1,
                _ => self.c.r5xx += 1,
            }
        }
        let fd = self.conns[idx].fd;
        let r = unsafe { send(fd, data.as_ptr(), data.len(), MSG_NOSIGNAL) };
        if r == data.len() as isize {
            self.c.bytes_out += data.len() as u64;
            self.enter_drain(idx, now);
        } else if r >= 0 {
            self.c.bytes_out += r as u64;
            self.start_pending(idx, data, r as usize, now);
        } else {
            let e = errno();
            if e == EAGAIN {
                self.start_pending(idx, data, 0, now);
            } else {
                self.close_conn(idx);
            }
        }
    }

    fn start_pending(&mut self, idx: usize, data: &[u8], off: usize, now: u32) {
        let len = data.len() - off;
        let Some(blk) = self.out_free.pop() else {
            self.close_conn(idx);
            return;
        };
        if len > OUT_SIZE {
            self.out_free.push(blk);
            self.close_conn(idx);
            return;
        }
        let base = blk as usize * OUT_SIZE;
        self.out_blocks[base..base + len].copy_from_slice(&data[off..]);
        let c = &mut self.conns[idx];
        c.out_slot = blk;
        c.out_off = 0;
        c.out_len = len as u16;
        c.state = ST_WRITE;
        c.deadline = now.wrapping_add(WRITE_MS);
        self.set_events(idx, EV_IN | EV_OUT);
    }

    fn respond_static(&mut self, idx: usize, id: u32, now: u32) {
        let fd = self.conns[idx].fd;
        let r = {
            let s = &self.static_resp[id as usize];
            unsafe { send(fd, s.as_ptr(), s.len(), MSG_NOSIGNAL) }
        };
        if r == self.static_resp[id as usize].len() as isize {
            self.c.bytes_out += r as u64;
            self.enter_drain(idx, now);
        } else if r >= 0 {
            self.c.bytes_out += r as u64;
            let c = &mut self.conns[idx];
            c.out_slot = STATIC_FLAG | id;
            c.out_off = r as u32;
            c.out_len = 0;
            c.state = ST_WRITE;
            c.deadline = now.wrapping_add(WRITE_MS);
            self.set_events(idx, EV_IN | EV_OUT);
        } else if errno() == EAGAIN {
            let c = &mut self.conns[idx];
            c.out_slot = STATIC_FLAG | id;
            c.out_off = 0;
            c.out_len = 0;
            c.state = ST_WRITE;
            c.deadline = now.wrapping_add(WRITE_MS);
            self.set_events(idx, EV_IN | EV_OUT);
        } else {
            self.close_conn(idx);
        }
    }

    fn flush_out(&mut self, idx: usize, now: u32) {
        let (slot, off, len, fd) = {
            let c = &self.conns[idx];
            (c.out_slot, c.out_off as usize, c.out_len as usize, c.fd)
        };
        if slot == NONE {
            self.close_conn(idx);
            return;
        }
        let is_static = slot & STATIC_FLAG != 0;
        let r = if is_static {
            let s = &self.static_resp[(slot & !STATIC_FLAG) as usize];
            if off >= s.len() {
                self.enter_drain(idx, now);
                return;
            }
            unsafe { send(fd, s[off..].as_ptr(), s.len() - off, MSG_NOSIGNAL) }
        } else {
            let base = slot as usize * OUT_SIZE + off;
            if off >= len {
                self.free_out(slot);
                self.conns[idx].out_slot = NONE;
                self.enter_drain(idx, now);
                return;
            }
            unsafe { send(fd, self.out_blocks[base..].as_ptr(), len - off, MSG_NOSIGNAL) }
        };
        if r > 0 {
            self.c.bytes_out += r as u64;
            let sent = off + r as usize;
            let done = if is_static {
                sent == self.static_resp[(slot & !STATIC_FLAG) as usize].len()
            } else {
                r as usize == len - off
            };
            if done {
                if !is_static {
                    self.free_out(slot);
                }
                self.conns[idx].out_slot = NONE;
                self.enter_drain(idx, now);
            } else {
                self.conns[idx].out_off = sent as u32;
                self.conns[idx].deadline = now.wrapping_add(WRITE_MS);
            }
        } else if r == 0 {
            self.close_conn(idx);
        } else {
            let e = errno();
            if e != EAGAIN && e != EINTR {
                self.close_conn(idx);
            }
        }
    }

    fn accept(&mut self, now: u32) {
        loop {
            let mut addr = sockaddr_in { sin_family: 0, sin_port: 0, sin_addr: 0, sin_zero: [0; 8] };
            let mut alen = size_of::<sockaddr_in>() as socklen_t;
            let fd = unsafe { accept4(self.lfd, &mut addr, &mut alen, SOCK_NONBLOCK | SOCK_CLOEXEC) };
            if fd < 0 {
                let e = errno();
                if e == EAGAIN {
                    break;
                }
                if e == EINTR {
                    continue;
                }
                // EMFILE/ENFILE or similar: do not spin.
                std::thread::sleep(std::time::Duration::from_millis(10));
                break;
            }
            let idx = match self.conn_free.pop() {
                Some(i) => i as usize,
                None => {
                    let _ = unsafe { send(fd, RESP_503.as_ptr(), RESP_503.len(), MSG_NOSIGNAL) };
                    unsafe { close(fd) };
                    continue;
                }
            };
            let c = &mut self.conns[idx];
            c.fd = fd;
            c.state = ST_READ;
            c.events = EV_IN;
            c.out_slot = NONE;
            c.start = now;
            c.deadline = 0;
            c.mailbox = NONE;
            c.ip = addr.sin_addr;
            let mut ev = epoll_event { events: EPOLLIN | EPOLLRDHUP, data: idx as u64 + 1 };
            if unsafe { epoll_ctl(self.epfd, EPOLL_CTL_ADD, fd, &mut ev) } != 0 {
                self.close_conn(idx);
            }
        }
    }

    fn handle_event(&mut self, idx: usize, ev: u32, now: u32) {
        let st = self.conns[idx].state;
        match st {
            ST_READ => {
                if ev & (EPOLLERR | EPOLLHUP) != 0 {
                    self.close_conn(idx);
                } else if ev & EPOLLIN != 0 {
                    self.read_req(idx, now);
                }
            }
            ST_WRITE => {
                if ev & EPOLLOUT != 0 {
                    self.flush_out(idx, now);
                } else if ev & (EPOLLERR | EPOLLHUP | EPOLLRDHUP) != 0 {
                    self.close_conn(idx);
                }
            }
            ST_DRAIN | ST_PARKED => {
                if ev & (EPOLLRDHUP | EPOLLHUP | EPOLLERR | EPOLLIN) != 0 {
                    self.close_conn(idx);
                }
            }
            _ => {}
        }
    }

    fn read_req(&mut self, idx: usize, now: u32) {
        let mut buf = [0u8; 4096];
        let fd = self.conns[idx].fd;
        let n = unsafe { recv(fd, buf.as_mut_ptr(), buf.len(), MSG_PEEK) };
        if n == 0 {
            self.close_conn(idx);
            return;
        }
        if n < 0 {
            let e = errno();
            if e != EAGAIN && e != EINTR {
                self.close_conn(idx);
            }
            return;
        }
        let n = n as usize;
        let Some((hdr_end, cl)) = head_meta(&buf[..n]) else {
            if n >= MAX_HEAD + 4 {
                self.respond(idx, RESP_400, now);
            }
            return;
        };
        if cl > MAX_BODY || hdr_end > MAX_HEAD {
            self.respond(idx, RESP_400, now);
            return;
        }
        let total = hdr_end + 4 + cl;
        if total > buf.len() {
            self.respond(idx, RESP_400, now);
            return;
        }
        if n < total {
            return; // wait for the rest; the kernel holds it in the small receive buffer
        }
        let m = unsafe { recv(fd, buf.as_mut_ptr(), total, 0) };
        if m != total as isize {
            self.close_conn(idx);
            return;
        }
        self.dispatch(idx, &buf[..total], now);
    }

    fn dispatch(&mut self, idx: usize, buf: &[u8], now: u32) {
        let Some(req) = parse_req(buf) else {
            self.respond(idx, RESP_400, now);
            return;
        };
        if req.method == b"GET" && (req.path == b"/" || req.path == b"/app.js" || req.path == b"/style.css") {
            let id = if req.path == b"/" { 0 } else if req.path == b"/app.js" { 1 } else { 2 };
            self.respond_static(idx, id, now);
            return;
        }
        self.c.req += 1;
        let ip = self.conns[idx].ip;
        if !self.no_rl && !self.ip_allow(ip, now) {
            self.respond(idx, RESP_429, now);
            return;
        }
        if req.method == b"GET" {
            if req.path == b"/global" {
                self.handle_global_get(idx, req.query, now);
            } else {
                self.respond(idx, RESP_404, now);
            }
        } else if req.method == b"POST" {
            if !req.ct_json {
                self.respond(idx, RESP_400, now);
                return;
            }
            if req.path == b"/wait" {
                self.handle_wait(idx, req.body, now);
            } else if req.path == b"/send" {
                self.handle_send(idx, req.body, now);
            } else if req.path == b"/recv" {
                self.handle_recv(idx, req.body, now);
            } else if req.path == b"/leave" {
                self.handle_leave(idx, req.body, now);
            } else if req.path == b"/global" {
                self.handle_global_post(idx, req.body, now);
            } else {
                self.respond(idx, RESP_404, now);
            }
        } else {
            self.respond(idx, RESP_404, now);
        }
    }

    // ---------- rate limits ----------
    fn ip_allow(&mut self, ip: u32, now: u32) -> bool {
        let key = ip | 1; // never 0
        let i = ((key.wrapping_mul(0x9e37_79b1)) >> 16) as usize & (N_RL - 1);
        let b = &mut self.iprl[i];
        if b.key != key {
            b.key = key;
            b.tokens = IP_BUCKET_CAP;
            b.last = now;
        } else {
            let el = now.wrapping_sub(b.last);
            if el > 0 && el < 60_000 {
                b.tokens = (b.tokens + el.saturating_mul(IP_REFILL_PER_MS)).min(IP_BUCKET_CAP);
                b.last = now;
            } else if el >= 60_000 {
                b.last = now;
            }
        }
        if b.tokens >= ONE_REQ {
            b.tokens -= ONE_REQ;
            true
        } else {
            false
        }
    }

    fn mbx_allow(&mut self, mid: u32, now: u32) -> bool {
        let m = &mut self.mbx[mid as usize];
        let el = now.wrapping_sub(m.token_ms);
        if el > 0 && el < 10_000 {
            let add = (el.saturating_mul(MBX_REFILL_PER_MS)).min(MBX_BUCKET_CAP as u32) as u16;
            m.tokens = (m.tokens as u32 + add as u32).min(MBX_BUCKET_CAP as u32) as u16;
            m.token_ms = now;
        } else if el >= 10_000 {
            m.tokens = MBX_BUCKET_CAP;
            m.token_ms = now;
        }
        if m.tokens >= ONE_MSG {
            m.tokens -= ONE_MSG;
            true
        } else {
            false
        }
    }

    // ---------- queue and mailbox pool helpers ----------
    fn q_push(&mut self, id: u32) {
        let cap = self.q_ring.len();
        if self.q_count == cap {
            // Compact: keep only live queued entries. Rare.
            let old = std::mem::take(&mut self.q_ring);
            let mut k = 0usize;
            let n = self.q_count;
            for j in 0..n {
                let id = old[(self.q_head + j) % cap];
                if self.q[id as usize].state == Q_QUEUED {
                    self.q_ring[k] = id;
                    k += 1;
                }
            }
            self.q_ring.truncate(cap);
            self.q_ring.resize(cap, 0);
            self.q_head = 0;
            self.q_tail = k;
            self.q_count = k;
            if k == cap {
                return; // cannot happen: more live queued than entries
            }
        }
        self.q_ring[self.q_tail] = id;
        self.q_tail = (self.q_tail + 1) % cap;
        self.q_count += 1;
    }

    fn q_pop(&mut self) -> Option<u32> {
        if self.q_count == 0 {
            return None;
        }
        let cap = self.q_ring.len();
        let id = self.q_ring[self.q_head];
        self.q_head = (self.q_head + 1) % cap;
        self.q_count -= 1;
        Some(id)
    }

    fn q_alloc(&mut self) -> Option<u32> {
        self.q_free.pop()
    }

    fn q_free_entry(&mut self, id: u32) {
        let e = &self.q[id as usize];
        if e.state == Q_FREE {
            return;
        }
        let h = hash16(&e.r);
        self.q[id as usize].state = Q_FREE;
        ht_remove(&mut self.qht, h, id);
        self.q_free.push(id);
    }

    fn qht_find(&self, key: &[u8; 16]) -> Option<u32> {
        let h = hash16(key);
        let pool = &self.q;
        ht_find(&self.qht, h, |id| {
            let e = &pool[id as usize];
            e.state != Q_FREE && &e.r == key
        })
        .map(|(_pos, id)| id)
    }

    fn qht_insert(&mut self, key: &[u8; 16], id: u32) -> bool {
        let h = hash16(key);
        ht_insert(&mut self.qht, h, id)
    }

    fn mbx_alloc(&mut self, _now: u32) -> Option<u32> {
        let id = self.mbx_free.pop()?;
        self.mbx[id as usize] = Mailbox::default();
        self.mbx[id as usize].used = true;
        // Least-recently-used list: the tick expires mailboxes from the head only.
        self.mbx_lru_push(id);
        Some(id)
    }

    fn mbx_lru_unlink(&mut self, mid: u32) {
        let (p, n) = {
            let m = &self.mbx[mid as usize];
            (m.lru_prev, m.lru_next)
        };
        if p != NONE {
            self.mbx[p as usize].lru_next = n;
        } else if self.lru_head == mid {
            self.lru_head = n;
        }
        if n != NONE {
            self.mbx[n as usize].lru_prev = p;
        } else if self.lru_tail == mid {
            self.lru_tail = p;
        }
        let m = &mut self.mbx[mid as usize];
        m.lru_prev = NONE;
        m.lru_next = NONE;
    }

    fn mbx_lru_push(&mut self, mid: u32) {
        let tail = self.lru_tail;
        {
            let m = &mut self.mbx[mid as usize];
            m.lru_prev = tail;
            m.lru_next = NONE;
        }
        if tail != NONE {
            self.mbx[tail as usize].lru_next = mid;
        } else {
            self.lru_head = mid;
        }
        self.lru_tail = mid;
    }

    fn mbx_touch(&mut self, mid: u32, now: u32) {
        self.mbx[mid as usize].last_used = now;
        if self.lru_tail != mid {
            self.mbx_lru_unlink(mid);
            self.mbx_lru_push(mid);
        }
    }

    fn mbht_find(&self, kind: MbKey, key: &[u8; 16]) -> Option<(u32, usize)> {
        let h = hash16(key);
        let slots = match kind {
            MbKey::R => &self.rht,
            MbKey::S => &self.sht,
        };
        let pool = &self.mbx;
        ht_find(slots, h, |id| {
            let side = (id & 1) as usize;
            let m = &pool[(id >> 1) as usize];
            m.used
                && match kind {
                    MbKey::R => &m.r[side],
                    MbKey::S => &m.s[side],
                } == key
        })
        .map(|(_pos, id)| (id >> 1, (id & 1) as usize))
    }

    fn mbht_insert(&mut self, kind: MbKey, mid: u32, side: usize) -> bool {
        let m = &self.mbx[mid as usize];
        let tok = match kind {
            MbKey::R => &m.r[side],
            MbKey::S => &m.s[side],
        };
        let h = hash16(tok);
        let slots = match kind {
            MbKey::R => &mut self.rht,
            MbKey::S => &mut self.sht,
        };
        ht_insert(slots, h, mid * 2 + side as u32)
    }

    fn mbht_remove(&mut self, kind: MbKey, mid: u32, side: usize) {
        let m = &self.mbx[mid as usize];
        let tok = match kind {
            MbKey::R => &m.r[side],
            MbKey::S => &m.s[side],
        };
        let h = hash16(tok);
        let slots = match kind {
            MbKey::R => &mut self.rht,
            MbKey::S => &mut self.sht,
        };
        ht_remove(slots, h, mid * 2 + side as u32);
    }

    /// Free a mailbox. wake: 0 = none, 1 = tell parked polls "left", 2 = answer parked polls 410.
    fn mbx_free(&mut self, id: u32, wake: u8, now: u32) {
        let i = id as usize;
        if !self.mbx[i].used {
            return;
        }
        let p0 = self.mbx[i].pending[0];
        let p1 = self.mbx[i].pending[1];
        let rq0 = self.mbx[i].ready_q[0];
        let rq1 = self.mbx[i].ready_q[1];
        self.mbx_lru_unlink(id);
        self.mbht_remove(MbKey::R, id, 0);
        self.mbht_remove(MbKey::R, id, 1);
        self.mbht_remove(MbKey::S, id, 0);
        self.mbht_remove(MbKey::S, id, 1);
        let mut h = self.mbx[i].head;
        while h != NONE {
            let next = self.msgs[h as usize].next;
            self.msg_free.push(h);
            h = next;
        }
        {
            let m = &mut self.mbx[i];
            m.used = false;
            m.pending = [0, 0];
            m.ready_q = [NONE, NONE];
            m.head = NONE;
            m.tail = NONE;
            m.n_msgs = 0;
            m.bytes = 0;
        }
        self.mbx_free.push(id);
        for q in [rq0, rq1] {
            if q != NONE && (q as usize) < self.q.len() {
                let e = &self.q[q as usize];
                if e.state == Q_READY && e.mailbox == id {
                    self.q_free_entry(q);
                }
            }
        }
        if wake != 0 {
            let resp = if wake == 1 { RESP_LEFT } else { RESP_410 };
            for p in [p0, p1] {
                if p != 0 {
                    let cidx = (p - 1) as usize;
                    if cidx < self.conns.len() && self.conns[cidx].state == ST_PARKED {
                        self.respond(cidx, resp, now);
                    }
                }
            }
        }
    }

    fn make_pair(&mut self, a: u32, b: u32, now: u32) -> Option<([u8; 16], [u8; 65])> {
        let (ar, as_, ak) = {
            let e = &self.q[a as usize];
            (e.r, e.s, e.k)
        };
        let (br, bs, bk) = {
            let e = &self.q[b as usize];
            (e.r, e.s, e.k)
        };
        let mid = self.mbx_alloc(now)?;
        {
            let m = &mut self.mbx[mid as usize];
            m.r[0] = ar;
            m.s[0] = as_;
            m.k[0] = ak;
            m.r[1] = br;
            m.s[1] = bs;
            m.k[1] = bk;
            m.last_used = now;
            m.token_ms = now;
            m.tokens = MBX_BUCKET_CAP;
            m.ready_q = [NONE, b];
        }
        let ok = self.mbht_insert(MbKey::R, mid, 0)
            && self.mbht_insert(MbKey::R, mid, 1)
            && self.mbht_insert(MbKey::S, mid, 0)
            && self.mbht_insert(MbKey::S, mid, 1);
        if !ok {
            self.mbht_remove(MbKey::R, mid, 0);
            self.mbht_remove(MbKey::R, mid, 1);
            self.mbht_remove(MbKey::S, mid, 0);
            self.mbht_remove(MbKey::S, mid, 1);
            self.mbx[mid as usize].used = false;
            self.mbx[mid as usize].ready_q = [NONE, NONE];
            self.mbx_free.push(mid);
            return None;
        }
        {
            let e = &mut self.q[b as usize];
            e.state = Q_READY;
            e.side = 1;
            e.mailbox = mid;
            e.last_seen = now;
        }
        self.q_free_entry(a);
        self.c.matches += 1;
        Some((bs, bk))
    }

    fn try_match(&mut self, my_q: u32, now: u32) -> MatchRes {
        loop {
            let Some(oid) = self.q_pop() else {
                return MatchRes::Waiting;
            };
            let (ostate, olast) = {
                let e = &self.q[oid as usize];
                (e.state, e.last_seen)
            };
            if oid == my_q {
                if ostate == Q_QUEUED {
                    self.q_push(my_q);
                    return MatchRes::Waiting;
                }
                continue;
            }
            if ostate != Q_QUEUED {
                continue;
            }
            if now.wrapping_sub(olast) > Q_TTL {
                self.q_free_entry(oid);
                continue;
            }
            match self.make_pair(my_q, oid, now) {
                Some(p) => return MatchRes::Peer(p.0, p.1),
                None => {
                    // Resource busy: drop my entry and put the other one back.
                    self.q_free_entry(my_q);
                    self.q_push(oid);
                    return MatchRes::Busy;
                }
            }
        }
    }

    // ---------- endpoint handlers ----------
    fn reply_peer(&mut self, idx: usize, ps: &[u8; 16], pk: &[u8; 65], now: u32) {
        let mut body = [0u8; 180];
        body[..6].copy_from_slice(b"{\"s\":\"");
        hex_encode(ps, &mut body[6..38]);
        body[38..45].copy_from_slice(b"\",\"k\":\"");
        hex_encode(pk, &mut body[45..175]);
        body[175..177].copy_from_slice(b"\"}");
        let mut out = [0u8; 512];
        let n = json_resp(&mut out, &body[..177]);
        self.respond(idx, &out[..n], now);
    }

    fn handle_wait(&mut self, idx: usize, body: &[u8], now: u32) {
        let mut r = [0u8; 16];
        let mut s = [0u8; 16];
        let mut k = [0u8; 65];
        let mut tb = [0u8; 64];
        let mut kb = [0u8; 260];
        let Some(rl) = json_string_field(body, "r", &mut tb) else { self.respond(idx, RESP_400, now); return; };
        let Some(rn) = hex_decode(&tb[..rl], &mut r) else { self.respond(idx, RESP_400, now); return; };
        let Some(sl) = json_string_field(body, "s", &mut tb) else { self.respond(idx, RESP_400, now); return; };
        let Some(sn) = hex_decode(&tb[..sl], &mut s) else { self.respond(idx, RESP_400, now); return; };
        let Some(kl) = json_string_field(body, "k", &mut kb) else { self.respond(idx, RESP_400, now); return; };
        let Some(kn) = hex_decode(&kb[..kl], &mut k) else { self.respond(idx, RESP_400, now); return; };
        if rn != 16 || sn != 16 || kn != 65 {
            self.respond(idx, RESP_400, now);
            return;
        }
        let mut found = self.qht_find(&r);
        if let Some(qidx) = found {
            let (state, last) = {
                let e = &self.q[qidx as usize];
                (e.state, e.last_seen)
            };
            if state == Q_READY && now.wrapping_sub(last) > Q_TTL {
                // Matched 20+ s ago and never picked up: drop the entry lazily.
                self.q_free_entry(qidx);
                found = None;
            }
        }
        match found {
            Some(qidx) => {
                let (state, mid, side) = {
                    let e = &self.q[qidx as usize];
                    (e.state, e.mailbox, e.side as usize)
                };
                if state == Q_READY && (mid as usize) < self.mbx.len() && self.mbx[mid as usize].used {
                    let (ps, pk) = {
                        let m = &mut self.mbx[mid as usize];
                        m.ready_q[side] = NONE;
                        (m.s[1 - side], m.k[1 - side])
                    };
                    self.mbx_touch(mid, now);
                    self.q_free_entry(qidx);
                    self.reply_peer(idx, &ps, &pk, now);
                } else {
                    self.q[qidx as usize].last_seen = now;
                    match self.try_match(qidx, now) {
                        MatchRes::Peer(ps, pk) => self.reply_peer(idx, &ps, &pk, now),
                        MatchRes::Waiting => self.respond(idx, RESP_204, now),
                        MatchRes::Busy => self.respond(idx, RESP_503, now),
                    }
                }
            }
            None => {
                let Some(qidx) = self.q_alloc() else { self.respond(idx, RESP_503, now); return; };
                {
                    let e = &mut self.q[qidx as usize];
                    e.r = r;
                    e.s = s;
                    e.k = k;
                    e.last_seen = now;
                    e.mailbox = NONE;
                    e.state = Q_QUEUED;
                    e.side = 0;
                }
                if !self.qht_insert(&r, qidx) {
                    self.q[qidx as usize].state = Q_FREE;
                    self.q_free.push(qidx);
                    self.respond(idx, RESP_503, now);
                    return;
                }
                self.q_push(qidx);
                match self.try_match(qidx, now) {
                    MatchRes::Peer(ps, pk) => self.reply_peer(idx, &ps, &pk, now),
                    MatchRes::Waiting => self.respond(idx, RESP_204, now),
                    MatchRes::Busy => self.respond(idx, RESP_503, now),
                }
            }
        }
    }

    /// Build and send a {"m":[...]} response from the mailbox queue (up to 4 messages).
    fn send_msgs(&mut self, mid: u32, idx: usize, now: u32) {
        let mut body = [0u8; 1300];
        let mut o = 0usize;
        put(&mut body, &mut o, b"{\"m\":[");
        let mut count = 0usize;
        while count < 4 {
            let h = self.mbx[mid as usize].head;
            if h == NONE {
                break;
            }
            let hi = h as usize;
            let mlen = self.msgs[hi].len as usize;
            let b64len = mlen.div_ceil(3) * 4;
            if o + b64len + 4 > body.len() {
                break;
            }
            if count > 0 {
                put(&mut body, &mut o, b",");
            }
            put(&mut body, &mut o, b"\"");
            let tmp = self.msgs[hi].data;
            o += b64_encode(&tmp[..mlen], &mut body[o..]);
            put(&mut body, &mut o, b"\"");
            let next = self.msgs[hi].next;
            {
                let m = &mut self.mbx[mid as usize];
                m.head = next;
                if next == NONE {
                    m.tail = NONE;
                }
                m.n_msgs -= 1;
                m.bytes -= mlen as u16;
            }
            self.msg_free.push(h);
            self.c.recv_msgs += 1;
            count += 1;
        }
        put(&mut body, &mut o, b"]}");
        let mut out = [0u8; 1600];
        let n = json_resp(&mut out, &body[..o]);
        self.respond(idx, &out[..n], now);
    }

    fn handle_recv(&mut self, idx: usize, body: &[u8], now: u32) {
        let mut r = [0u8; 16];
        let mut tb = [0u8; 64];
        let Some(rl) = json_string_field(body, "r", &mut tb) else { self.respond(idx, RESP_400, now); return; };
        let Some(rn) = hex_decode(&tb[..rl], &mut r) else { self.respond(idx, RESP_400, now); return; };
        if rn != 16 {
            self.respond(idx, RESP_400, now);
            return;
        }
        let Some((mid, side)) = self.mbht_find(MbKey::R, &r) else {
            self.respond(idx, RESP_410, now);
            return;
        };
        self.mbx_touch(mid, now);
        if self.mbx[mid as usize].n_msgs > 0 {
            self.send_msgs(mid, idx, now);
            return;
        }
        let prev = self.mbx[mid as usize].pending[side];
        self.mbx[mid as usize].pending[side] = 0;
        if prev != 0 {
            let pidx = (prev - 1) as usize;
            if pidx < self.conns.len() && self.conns[pidx].state == ST_PARKED {
                self.respond(pidx, RESP_204, now);
            }
        }
        self.mbx[mid as usize].pending[side] = idx as u32 + 1;
        // Long-poll sockets live for seconds: give them small buffers and detect dead peers.
        let fd = self.conns[idx].fd;
        let one: i32 = 1;
        unsafe {
            set_opt(fd, IPPROTO_TCP, TCP_NODELAY, one);
            set_opt(fd, SOL_SOCKET, SO_SNDBUF, 8192);
            set_opt(fd, SOL_SOCKET, SO_RCVBUF, 4096);
            set_opt(fd, SOL_SOCKET, SO_KEEPALIVE, 1);
            set_opt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, 60_000);
            set_opt(fd, IPPROTO_TCP, TCP_KEEPIDLE, 60);
            set_opt(fd, IPPROTO_TCP, TCP_KEEPINTVL, 10);
            set_opt(fd, IPPROTO_TCP, TCP_KEEPCNT, 3);
        }
        let c = &mut self.conns[idx];
        c.state = ST_PARKED;
        c.mailbox = mid;
        c.side = side as u8;
        c.deadline = now.wrapping_add(POLL_MS);
        self.set_events(idx, EV_IN);
    }

    fn handle_send(&mut self, idx: usize, body: &[u8], now: u32) {
        let mut to = [0u8; 16];
        let mut tb = [0u8; 64];
        let mut mb = [0u8; 384];
        let mut payload = [0u8; MAX_PAYLOAD];
        let Some(tl) = json_string_field(body, "to", &mut tb) else { self.respond(idx, RESP_400, now); return; };
        let Some(tn) = hex_decode(&tb[..tl], &mut to) else { self.respond(idx, RESP_400, now); return; };
        if tn != 16 {
            self.respond(idx, RESP_400, now);
            return;
        }
        let Some(ml) = json_string_field(body, "m", &mut mb) else { self.respond(idx, RESP_400, now); return; };
        let Some(pl) = b64_decode(&mb[..ml], &mut payload) else { self.respond(idx, RESP_400, now); return; };
        if pl == 0 || pl > MAX_PAYLOAD {
            self.respond(idx, RESP_400, now);
            return;
        }
        let Some((mid, rside)) = self.mbht_find(MbKey::S, &to) else {
            self.respond(idx, RESP_410, now);
            return;
        };
        if !self.mbx_allow(mid, now) {
            self.respond(idx, RESP_429, now);
            return;
        }
        if self.mbx[mid as usize].n_msgs >= MBX_MAX_MSGS || self.mbx[mid as usize].bytes as usize + pl > MBX_MAX_BYTES {
            self.respond(idx, RESP_429, now);
            return;
        }
        let Some(msg_id) = self.msg_free.pop() else {
            self.respond(idx, RESP_503, now);
            return;
        };
        {
            let m = &mut self.msgs[msg_id as usize];
            m.len = pl as u16;
            m.next = NONE;
            m.data[..pl].copy_from_slice(&payload[..pl]);
        }
        {
            let tail = self.mbx[mid as usize].tail;
            if tail == NONE {
                self.mbx[mid as usize].head = msg_id;
            } else {
                self.msgs[tail as usize].next = msg_id;
            }
            let m = &mut self.mbx[mid as usize];
            m.tail = msg_id;
            m.n_msgs += 1;
            m.bytes += pl as u16;
        }
        self.mbx_touch(mid, now);
        let pend = self.mbx[mid as usize].pending[rside];
        if pend != 0 {
            self.mbx[mid as usize].pending[rside] = 0;
            let pidx = (pend - 1) as usize;
            if pidx < self.conns.len() && self.conns[pidx].state == ST_PARKED {
                self.send_msgs(mid, pidx, now);
            }
        }
        self.c.sends += 1;
        self.respond(idx, RESP_204, now);
    }

    fn handle_leave(&mut self, idx: usize, body: &[u8], now: u32) {
        let mut r = [0u8; 16];
        let mut tb = [0u8; 64];
        let Some(rl) = json_string_field(body, "r", &mut tb) else { self.respond(idx, RESP_400, now); return; };
        let Some(rn) = hex_decode(&tb[..rl], &mut r) else { self.respond(idx, RESP_400, now); return; };
        if rn != 16 {
            self.respond(idx, RESP_400, now);
            return;
        }
        if let Some((mid, side)) = self.mbht_find(MbKey::R, &r) {
            let pside = 1 - side;
            let pc = self.mbx[mid as usize].pending[pside];
            let oc = self.mbx[mid as usize].pending[side];
            self.mbx[mid as usize].pending[pside] = 0;
            self.mbx[mid as usize].pending[side] = 0;
            if pc != 0 {
                let pidx = (pc - 1) as usize;
                if pidx < self.conns.len() && self.conns[pidx].state == ST_PARKED {
                    self.respond(pidx, RESP_LEFT, now);
                }
            }
            if oc != 0 {
                let cidx = (oc - 1) as usize;
                if cidx < self.conns.len() && self.conns[cidx].state == ST_PARKED {
                    self.respond(cidx, RESP_410, now);
                }
            }
            self.mbx_free(mid, 0, now);
        } else if let Some(q) = self.qht_find(&r) {
            self.q_free_entry(q);
        }
        self.respond(idx, RESP_204, now);
    }

    fn handle_global_get(&mut self, idx: usize, query: &[u8], now: u32) {
        self.c.ggets += 1;
        let mut since: Option<u32> = None;
        for part in query.split(|&b| b == b'&') {
            if let Some(v) = part.strip_prefix(b"since=") {
                since = parse_u32(v);
            }
        }
        let head = self.g_head;
        let mut body = [0u8; 1300];
        let mut o = 0usize;
        put(&mut body, &mut o, b"{\"h\":");
        o += write_u32(&mut body[o..], head);
        put(&mut body, &mut o, b",\"m\":[");
        if let Some(s) = since {
            let oldest = if self.g_count == 0 { head.saturating_add(1) } else { head.saturating_sub(self.g_count as u32 - 1) };
            let start = s.saturating_add(1).max(oldest);
            let mut first = true;
            let mut seq = start;
            while seq <= head && seq != 0 {
                let slot = self.gring[((seq - 1) as usize) % GLOBAL_CAP];
                if slot.seq != seq {
                    break;
                }
                let len = slot.len as usize;
                let nlen = slot.nlen as usize;
                let mut esc = [0u8; 512];
                let mut nesc = [0u8; 64];
                let Some(esc_len) = json_escape(&slot.text[..len], &mut esc) else { break; };
                let Some(nesc_len) = json_escape(&slot.name[..nlen], &mut nesc) else { break; };
                if o + esc_len + nesc_len + 32 > body.len() {
                    break;
                }
                if !first {
                    put(&mut body, &mut o, b",");
                }
                first = false;
                put(&mut body, &mut o, b"[");
                o += write_u32(&mut body[o..], seq);
                put(&mut body, &mut o, b",\"");
                put(&mut body, &mut o, &nesc[..nesc_len]);
                put(&mut body, &mut o, b"\",\"");
                put(&mut body, &mut o, &esc[..esc_len]);
                put(&mut body, &mut o, b"\"]");
                seq = seq.wrapping_add(1);
            }
        }
        put(&mut body, &mut o, b"]}");
        let mut out = [0u8; 1600];
        let n = json_resp(&mut out, &body[..o]);
        self.respond(idx, &out[..n], now);
    }

    fn handle_global_post(&mut self, idx: usize, body: &[u8], now: u32) {
        let mut tb = [0u8; GLOBAL_MAX_TEXT];
        let Some(len) = json_string_field(body, "m", &mut tb) else { self.respond(idx, RESP_400, now); return; };
        if len == 0 || !clean_text(&tb[..len]) {
            self.respond(idx, RESP_400, now);
            return;
        }
        // Optional display name, 0-24 bytes of clean text.
        let mut nb = [0u8; GLOBAL_NAME_MAX];
        let mut nlen = 0usize;
        if let Some(nl) = json_string_field(body, "u", &mut nb) {
            if nl > 0 && !clean_text(&nb[..nl]) {
                self.respond(idx, RESP_400, now);
                return;
            }
            nlen = nl;
        }
        // Global chat cap: at most GLOBAL_PER_SEC messages per second for everyone.
        let sec = now / 1000;
        if self.g_rate_sec != sec {
            self.g_rate_sec = sec;
            self.g_rate_count = 0;
        }
        if self.g_rate_count >= GLOBAL_PER_SEC {
            self.respond(idx, RESP_429, now);
            return;
        }
        self.g_rate_count += 1;
        self.g_head = self.g_head.wrapping_add(1);
        let slot = &mut self.gring[((self.g_head - 1) as usize) % GLOBAL_CAP];
        slot.seq = self.g_head;
        slot.len = len as u16;
        slot.nlen = nlen as u8;
        slot.name[..nlen].copy_from_slice(&nb[..nlen]);
        slot.text[..len].copy_from_slice(&tb[..len]);
        if self.g_count < GLOBAL_CAP {
            self.g_count += 1;
        }
        self.c.gposts += 1;
        self.respond(idx, RESP_204, now);
    }

    // ---------- 1 s tick ----------
    fn tick(&mut self, now: u32) {
        // Mailboxes expire 60 s after last use. The LRU head is the oldest.
        loop {
            let h = self.lru_head;
            if h == NONE || !self.mbx[h as usize].used {
                break;
            }
            if now.wrapping_sub(self.mbx[h as usize].last_used) < MBX_TTL {
                break;
            }
            self.mbx_free(h, 2, now);
        }
        // Connection deadlines. Skipped when no connection slot is in use.
        if self.conn_free.len() < self.conns.len() {
        for i in 0..self.conns.len() {
            let (state, deadline, start) = {
                let c = &self.conns[i];
                (c.state, c.deadline, c.start)
            };
            match state {
                ST_READ => {
                    if now.wrapping_sub(start) > READ_MS {
                        self.close_conn(i);
                    }
                }
                ST_DRAIN => {
                    if due(now, deadline) {
                        self.close_conn(i);
                    }
                }
                ST_WRITE => {
                    if due(now, deadline) {
                        self.close_conn(i);
                    }
                }
                ST_PARKED => {
                    if due(now, deadline) {
                        let (mid, side) = {
                            let c = &self.conns[i];
                            (c.mailbox as usize, c.side as usize)
                        };
                        if mid < self.mbx.len() && self.mbx[mid].used && self.mbx[mid].pending[side] == i as u32 + 1 {
                            self.mbx[mid].pending[side] = 0;
                        }
                        self.respond(i, RESP_204, now);
                    }
                }
                _ => {}
            }
        }
        }
    }

    fn print_stats(&mut self) {
        let mut parked = 0u64;
        for c in self.conns.iter() {
            if c.state == ST_PARKED {
                parked += 1;
            }
        }
        if parked > self.c.parked_max {
            self.c.parked_max = parked;
        }
        let rss_kb = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines().find(|l| l.starts_with("VmRSS:")).and_then(|l| {
                    l.split_whitespace().nth(1).and_then(|v| v.parse::<u64>().ok())
                })
            })
            .unwrap_or(0);
        let c = &self.c;
        println!(
            "stats t={} req={} r200={} r204={} r400={} r410={} r429={} r5xx={} matches={} sends={} recv_msgs={} ggets={} gposts={} parked={} parked_max={} conns={} q={} mbx={} msgs={} bytes_out={} rss_kb={}",
            now_ms() / 1000,
            c.req,
            c.r200,
            c.r204,
            c.r400,
            c.r410,
            c.r429,
            c.r5xx,
            c.matches,
            c.sends,
            c.recv_msgs,
            c.ggets,
            c.gposts,
            parked,
            c.parked_max,
            self.conns.len() - self.conn_free.len(),
            N_QUEUE - self.q_free.len(),
            N_MAILBOX - self.mbx_free.len(),
            N_MSG - self.msg_free.len(),
            c.bytes_out,
            rss_kb
        );
    }

    fn run(&mut self) {
        let mut events = [epoll_event { events: 0, data: 0 }; 256];
        let mut next_tick = now_ms().wrapping_add(1000);
        let mut next_stats = now_ms().wrapping_add(5000);
        loop {
            let now = now_ms();
            let mut timeout = 1000i32;
            if now.wrapping_sub(next_tick) < 0x8000_0000 {
                timeout = 0;
            } else {
                let d = next_tick.wrapping_sub(now);
                if d < 900 {
                    timeout = d as i32;
                }
            }
            let n = unsafe { epoll_wait(self.epfd, events.as_mut_ptr(), events.len() as i32, timeout) };
            let t = now_ms();
            if n > 0 {
                for i in 0..n as usize {
                    let data = events[i].data;
                    let ev = events[i].events;
                    if data == 0 {
                        self.accept(t);
                    } else {
                        let idx = (data - 1) as usize;
                        if idx < self.conns.len() {
                            self.handle_event(idx, ev, t);
                        }
                    }
                }
            }
            let t = now_ms();
            if t.wrapping_sub(next_tick) < 0x8000_0000 {
                self.tick(t);
                next_tick = next_tick.wrapping_add(1000);
                if next_tick.wrapping_sub(t) > 0x8000_0000 {
                    next_tick = t.wrapping_add(1000);
                }
            }
            if t.wrapping_sub(next_stats) < 0x8000_0000 {
                self.print_stats();
                next_stats = t.wrapping_add(5000);
            }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut ip = [0u8, 0, 0, 0];
    let mut port: u16 = 8090;
    let mut max_conns = MAX_CONNS_CAP;
    let mut no_rl = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("randoms-chat-challenge server");
                println!();
                println!("Usage: randoms-chat-challenge [OPTIONS]");
                println!();
                println!("Options:");
                println!("  --host <IP>          Bind address (default: 0.0.0.0)");
                println!("  --port <PORT>        Listen port (default: 8090)");
                println!("  --bind <IP:PORT>     Bind address and port (legacy)");
                println!("  --max-sockets <N>    Max held sockets (default: {})", MAX_CONNS_CAP);
                println!("  --no-ratelimit       Disable rate limiting");
                println!("  --help, -h           Show this help");
                std::process::exit(0);
            }
            "--host" => {
                if let Some(v) = args.get(i + 1) {
                    let oct: Vec<u8> = v.split('.').filter_map(|x| x.parse().ok()).collect();
                    if oct.len() == 4 {
                        ip = [oct[0], oct[1], oct[2], oct[3]];
                    }
                    i += 1;
                }
            }
            "--port" => {
                if let Some(v) = args.get(i + 1) {
                    if let Ok(pn) = v.parse() {
                        port = pn;
                    }
                    i += 1;
                }
            }
            "--bind" => {
                if let Some(v) = args.get(i + 1) {
                    if let Some((a, p)) = v.rsplit_once(':') {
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
            }
            "--no-ratelimit" => no_rl = true,
            "--max-sockets" => {
                if let Some(v) = args.get(i + 1) {
                    if let Ok(n) = v.parse::<usize>() {
                        max_conns = n.clamp(1, MAX_CONNS_CAP);
                    }
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }

    let mut srv = Server::new(max_conns, no_rl);
    if let Err(e) = srv.listen(ip, port) {
        eprintln!("listen failed: {e}");
        std::process::exit(1);
    }
    println!(
        "listening on {}.{}.{}.{}:{} max_conns={} no_ratelimit={} sizes: conn={} qentry={} mbx={} msg={}",
        ip[0], ip[1], ip[2], ip[3], port, max_conns, no_rl,
        size_of::<Conn>(), size_of::<QEntry>(), size_of::<Mailbox>(), size_of::<Msg>()
    );
    let _ = std::io::stdout().flush();
    srv.run();
}
