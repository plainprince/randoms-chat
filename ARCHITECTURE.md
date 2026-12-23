# Architecture: 1M active users on one Raspberry Pi 4 (8GB), session-light design

## 1. Target and hard facts

Measured on this Pi on 2026-12-22 unless marked as an estimate:

- Hardware: Pi 4 Model B, 8GB RAM, 4x Cortex-A72 at 1900 MHz, aarch64, Linux 6.18.60.
- Network: `eth0` is 1000 Mb/s full duplex. Top line rate is about 110-118 MB/s.
- RAM: 7,995,000 kB total (about 7.6 GiB). About 3.9 GB is available now. The desktop
  session uses the other 3.9 GB. A headless boot leaves about 7 GB usable.
- Swap: zram only. Do not count it for hot memory.
- Open files: `ulimit -n` is 524,288. That is the current hard cap for one process.
- Connection tracking: `nf_conntrack_max` is 262,144 and the module is loaded.
- One idle TCP socket costs **3.85 KB** of kernel memory (measured: 40,000 loopback
  sockets grew `Slab` by 150,480 kB). One queued 100-byte message adds **1.21 KB**
  per socket until it is delivered and acknowledged.
- Not measured yet: packets/s, syscalls/s, requests/s, connection setup rate, NIC
  small-packet rate.

The kernel cost above is the reason a held connection is expensive. The design below
does not hold a connection for every active user. It holds one only while that user
is actually in a chat or has a request open. Memory follows activity, not sign-ups.

## 2. Main rule: a session exists only while needed

"Million active users" means a million open pages. Most of them are reading, idle,
or doing something else at any moment. Only a small share is in the waiting room or
in a chat right now. The server should pay for that share only.

| User state | Held server socket | Server record | Requests |
|---|---|---|---|
| Page open, idle or reading | 0 | 0 | 0 |
| Waiting for a partner | 0 | Queue ticket, ~80 B, lives 20 s after last poll | `POST /wait` every 4 s |
| In a chat, waiting for a reply | 1 (long-poll, max 20 s) | Mailbox, ~64 B + queued messages, lives 60 s after last use | `POST /recv` held 20 s |
| In a chat, user just sent | 1 (same as above) | Same | `POST /send`, then `POST /recv` |
| Global chat tab visible | 0 | 0 | `GET /global` every 4 s |
| Global chat tab hidden | 0 | 0 | 0 |

- An idle user costs **zero** server memory. No socket, no record, no cursor.
- A waiting user costs about 80 B. No socket is held. If they close the page,
  nothing needs cleanup: the ticket expires by itself.
- A chatting user costs one socket plus a small mailbox.
- Hard cap `MAX_SOCKETS` (for example 300,000). When the cap is reached, the server
  answers new requests with `503` and `Retry-After: 3-10` (jitter). The client waits
  and retries. Chat stays available for admitted users; the rest wait in line.
- A long-poll is one HTTP request that the server leaves open until a message arrives
  or 20 s pass. It is not a permanent stream. After a reply, the client opens the
  next one. When the user clicks "Next" or closes the tab, the next poll never comes
  and the mailbox expires.

Example load: 1M pages open, 100k waiting, 50k chatting, 850k idle.
Sockets: 50k. Waiting queue: 8 MB. Mailboxes: a few MB. Chat socket memory: about
250 MB. Total under 0.6 GB on the Pi. The 1M-user goal no longer needs 1M sockets.

## 3. Where each piece of state lives

Put state on the client when the client can be trusted to keep it and losing it is
harmless. Keep state on the server only when it must be shared or secret for a short
time.

| Data | Owner | Lifetime |
|---|---|---|
| Identity: random receive token `r`, send token `s`, chat key pair | Client | Current chat only |
| Partner's send token and public key | Client | Current chat |
| Conversation history, drafts, UI state | Client (memory, optional `sessionStorage`) | Until tab closes |
| Global chat cursor `since=seq` | Client | Until page reload |
| Global chat ring (last 128 messages) + sequence number | Server | Fixed 128 KB ring |
| Waiting queue ticket `{r, s, k, last_seen}` | Server | 20 s after last poll |
| Chat mailboxes keyed by `r` and `s` | Server | 60 s after last use |
| Undelivered messages (max 8 per chat, 2 KB total) | Server | Delivered on next poll |
| Held long-poll requests | Server | Max 20 s |
| Rate-limit buckets (per IP, per mailbox) | Server | 10-60 s |

The server keeps no accounts, no profiles, no friend list, no pair table, no
per-user cursor, and no history. After a restart the global ring is empty, waiting
users and chatters get errors and restart with a new partner. That is acceptable
for a random chat with no accounts.

## 4. Protocol

Plain HTTP/1.1, one request per connection, response has `Connection: close`.
Tokens travel in POST bodies, never in URLs. Requests are at most 2 KB, bodies at
most 1 KB, responses at most 2 KB. A request must finish within 5 s.

| Endpoint | Body | Answer |
|---|---|---|
| `POST /wait` | `{r, s, k}` | `204` still waiting; `200 {peer_s, peer_k}` matched |
| `POST /send` | `{to: peer_s, m: ciphertext}` | `204` delivered or queued; `410` token dead; `429` slow down |
| `POST /recv` | `{r}` | Held up to 20 s. `200 {msgs: [...]}`; `204` timeout; `410` chat gone |
| `POST /leave` | `{r}` | `204`; tells the partner "left" on their held poll |
| `GET /global?since=seq` | none | `200` messages with `seq > since` plus current head `seq` |
| `POST /global` | `{m}` | `204`; server assigns `seq`; per-IP rate limit |

How it works:

- **Find partner.** Client makes random `r`, `s` (128-bit each) and an ephemeral
  key pair `k` (or plaintext mode: no key). First `POST /wait` adds a queue entry.
  Each later poll: if a partner is ready, return it and remove the entry; if the
  queue has another entry, match them now (lazy match, no background work) and
  create two mailboxes; otherwise `204`. Queue entries not polled for 20 s are
  skipped and reused. "Next" makes new tokens; the old entry just expires.
- **Send.** `POST /send` looks up the mailbox by `peer_s` and hands the message to a
  held `/recv` socket if one exists. Otherwise it appends to the mailbox (8 messages
  or 2 KB cap, then `429`). After 60 s without use the mailbox dies and `/send`
  returns `410`.
- **Receive.** `POST /recv` returns queued messages at once. If none, the socket is
  parked in an epoll slot until `/send`, `/leave`, timeout, or disconnect.
- **Leave.** Best-effort `POST /leave` writes a "left" message to the partner's held
  poll and frees both mailboxes. If it is lost, the partner sees no messages and
  the mailbox expires.
- **Global chat.** Server-side ring of the last 128 messages with a counter. The
  client polls with its own `since`. A new user starts at the head and sees only new
  messages. The server stores no cursor per user. Poll only while the tab is visible.
- **Errors.** `400` bad input, `410` dead chat, `429` rate limit, `503` + `Retry-After`
  when the socket cap or a pool is full. Clients retry with random delay.

Wire payloads are short: `m` is either UTF-8 text (global, plaintext mode) or
AES-GCM ciphertext with a 12-byte nonce and a 64-bit counter (1:1 with E2E).
Nicknames, if added later, are just message fields; no accounts.

## 5. Memory plan and caps

All pools are fixed size and allocated at startup. Nothing allocates after startup.
Indices are `u32`.

| Pool | Count | Size each | Total |
|---|---:|---:|---:|
| Socket records (held polls, in-flight requests) | 300,000 | 96 B | 29 MB |
| Queue entries | 1,050,000 | 80 B | 84 MB |
| Mailboxes | 300,000 | 64 B | 19 MB |
| Queued message pool | 65,536 msgs | 512 B | 32 MB |
| Token hash tables (queue, mailbox r, mailbox s, pending polls) | 2M slots | 8 B | 16 MB |
| Rate-limit buckets | 65,536 | 48 B | 3 MB |
| Global ring | 1 | 128 KB | 0.1 MB |
| Open-addressing index -> pool slots | - | - | ~16 MB |
| **Fixed total** | | | **~200 MB** |

Sockets add about 5 KB each (3.85 KB kernel measured + fd/epoll ~0.2 KB + buffers).
300k sockets = about 1.5 GB. Worst case total = about 1.7 GB. That fits in 7 GB
headless and, with a smaller cap, in the 3.9 GB free on the desktop right now.
Typical case (50k chatting) is under 0.6 GB.

Request rates:
- Idle users: zero.
- Waiting users: one small request per 4 s each. 100k waiting = 25k requests/s.
  That is the main CPU cost of short polls. If CPU, not sockets, turns out to be
  the limit, switch the queue to long-poll (one held socket per waiting user) and
  lower the rate. Measure both.
- Chatters: one new request per 20 s per socket plus sends. 50k chats = 2.5k
  requests/s, plus 1-2 requests per message.
- Global tab: one small request per 4 s per visible tab. This can be the largest
  request source. Clients must stop when hidden, and the server can raise `Retry-After`
  in the answer if read load is high.

## 6. Security without accounts

No accounts means there is nothing to log in to. It does not mean no risks. These
are the real ones and how the design handles them.

- **Guessing a chat or reading someone else's inbox.** Tokens `r` and `s` are
  128-bit random. There is no listing endpoint and no sequence. Split tokens: the
  partner gets only `s` (send-only). `r` stays with its owner, so a partner cannot
  read the mailbox. Tokens rotate on every "Next".
- **Reading messages on the server or in memory dumps.** Optional end-to-end
  encryption in the browser with WebCrypto: ECDH (P-256) per chat, AES-GCM per
  message. The server relays bytes and cannot read 1:1 chats. A third party who
  gets `s` can only inject garbage; GCM rejects it. Global chat stays plaintext by
  design.
- **XSS through message text.** This is the top real risk in an anonymous chat.
  Render only with `textContent`, never `innerHTML`, no HTML in messages. Serve
  the page with a strict CSP (`default-src 'self'`; no inline scripts; no third
  party origins) so a bug cannot load external code.
- **Cross-site requests.** Tokens are held in JS memory and sent in POST bodies,
  not cookies. Another site cannot read them or make the browser attach them. Use
  `Content-Type: application/json` and reject other types on state changes.
- **Token leaks in logs.** Never log tokens, bodies, or query strings. Tokens are
  in POST bodies; `/global` carries only a sequence number. No third-party assets
  means no `Referer` leaks to other sites.
- **Spam and floods.** Fixed size limits, per-IP token buckets (IPv6 bucketed by
  /64), per-mailbox limits (for example 5 messages/s, burst 10), a global-chat
  cap, and a global `503` shed when sockets or pools are full. Tokens are free, so
  per-token limits alone do not stop floods; IP limits do. Message loss is
  acceptable; unbounded memory is not.
- **Slow or stuck clients.** A held poll lives at most 20 s. A request must be
  complete in 5 s. `TCP_USER_TIMEOUT` 60 s drops dead peers. Small send and
  receive buffers (8 KB / 4 KB). No response is larger than 2 KB.
- **What is left.** No rate-limit stops a large botnet, and no E2E stops spam.
  Those are network-level problems (edge filtering, proof of work) and are out of
  scope for this Pi.

## 7. Server implementation

- No async runtime and no crates. `std` plus raw Linux syscalls: epoll, accept4,
  recv, sendmsg/writev, setsockopt, timerfd/eventfd, close. No heap allocation
  after startup.
- Fixed pools from section 5, touched page by page at startup. Free lists are
  `u32` stacks. Fixed open-addressing hash tables keyed by a 64-bit hash of the
  token, with full-token compare. Expiry sweep runs on the 1 s tick.
- One shared 16 KB read buffer per worker. HTTP parser reads request line and
  headers up to 2 KB, checks `Content-Length` (<= 1 KB), reads the body, runs the
  handler, writes the response, then waits for the client FIN (max 2 s) before
  close. Letting the client close first keeps `TIME_WAIT` on the client and avoids
  a server backlog of TIME_WAIT sockets after many short polls.
- Held `/recv` polls are parked: the handler stores the mailbox id and the
  connection id, returns to epoll without a response. `/send`, `/leave`, or the
  1 s timer completes it with a write and a close. `EPOLLRDHUP`/`EPOLLHUP` cancels.
- Socket options on each accepted socket: nonblocking, `TCP_NODELAY`, `SO_SNDBUF`
  8 KB, `SO_RCVBUF` 4 KB, `TCP_USER_TIMEOUT` 60 s, `TCP_KEEPIDLE` 60,
  `TCP_KEEPINTVL` 10, `TCP_KEEPCNT` 3. Keepalive matters less now that idle users
  have no socket.
- Event loop: one thread, one epoll set first. If CPU saturates, 4 workers (one per
  core) with `SO_REUSEPORT`, each with its own pools, and a small cross-worker
  message channel for `/send` to a mailbox owned by another worker. Start single.
- Accept loop drains until `EAGAIN`. Backlog 4096. If the socket cap or a pool is
  full, accept, answer `503` with `Retry-After: 3-10`, and close.
- Logging: in-memory counters only. Rate-limit error logs. The SD card must not
  take a write per request.
- TLS: only for public deployment. Since no connection is held, there is no TLS
  state per user between requests; browsers resume with session tickets, which are
  client-side state and a rotating key on the server. Even so, a handshake or
  resumption per short poll costs CPU. Terminate TLS at a small edge relay and
  forward plain HTTP to the Pi over a private link. That keeps the Pi's CPU for
  the chat itself. Plain HTTP is fine on LAN and in tests.

## 8. OS settings (recommended, not applied)

These need root. They are not changed yet.

| Setting | Value | Why |
|---|---|---|
| systemd `LimitNOFILE` | 400,000 | Enough for `MAX_SOCKETS` 300k + files; current 524,288 already covers a 300k cap |
| conntrack | NOTRACK for the chat port, or `nf_conntrack_max` >= 400,000 | 300k sockets cannot fit in the current 262,144 tracked flows |
| `net.core.somaxconn` | 65535 | Absorb reconnect bursts |
| `net.ipv4.tcp_max_syn_backlog` | 65535 | Same |
| `net.core.netdev_max_backlog` | 65535 | NIC receive backlog |

- Do not lower global `tcp_rmem`/`tcp_wmem`. Set small buffers per chat socket.
- Run the server headless for full-cap tests. In-memory logs only.
- zram stays for cold pages only.

## 9. Limits that stay, and fallbacks

- **Sockets while everyone chats at once.** If all 1M users are in chats at the same
  moment, they still need 1M sockets (about 3.9 GB of kernel memory plus message
  traffic). The socket cap sheds the excess with `503`. This is a choice, not a
  failure: the cap keeps the server alive and memory bounded.
- **1 Gbps link.** 50k chatters at 1 message/s each is 50k messages/s, about 10 MB/s
  with 200-byte messages; fine. 500k chatters at that rate is near the line limit.
  Message rate, not user count, is the network limit.
- **CPU.** Not yet measured. The main costs are short-poll request rate, connection
  setup rate, and JSON parsing. Gate 2 measures them.
- **TLS.** Use an edge relay for public HTTPS as described in section 7.
- **More users than one Pi can admit.** Run N Pis and shard the waiting pool by
  user id at the edge. The protocol stays the same.
- **Userspace TCP stack (AF_PACKET/AF_XDP).** Not needed. It only helps when many
  sockets must be held, and this design avoids held sockets.

## 10. Build order and gates

1. Skeleton: fixed pools, epoll loop, HTTP parser, `/wait`, `/send`, `/recv`,
   `/leave`, `/global`, static HTML + JS client with E2E, one HTML message rule
   (`textContent` only). Single thread. No crates.
2. Capacity gate on loopback: load generator with three mixes (all waiting, all
   chatting, 1M pages with 10% active). Grow to the 300k socket cap. Record req/s,
   connects/s, CPU, RSS, `Slab`. Find the Pi request ceiling and the best queue
   poll interval (4 s vs 8 s vs long-poll).
3. Behavior checks: `503` shed and retry, token expiry, `/leave` wake, mailbox
   caps, slow client, 1M-idle simulation.
4. OS prep and headless repeat of the capacity gate.
5. Real browser check: two tabs, two devices, partner leave, reconnect, global
   chat, hidden-tab polling stop. Then add worker sharding only if CPU needs it.
