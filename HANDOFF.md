# NipoVPN — project state and handoff

Working notes for whoever picks this up next. Everything below was verified on this
machine (macOS 27, arm64) against Debian 13 on the VPS unless marked otherwise.

## Repos and branches

| Remote | URL | Notes |
| --- | --- | --- |
| `origin` | https://github.com/MortezaBashsiz/nipovpn | upstream, read-only reference |
| `fork` | https://github.com/mraghakhani/nipovpn | the user's fork, push here |

- Base: v3.2.0, commit `b6b5f33`.
- Working branch: `fix/server-thread-wedge`.
- `bb2bb70` — server thread wedge fix + HTTP body reading rewrite (pushed).
- Next commit on top of it — performance work (TCP_NODELAY, progress-based write
  deadline, bounded pipelined relay, new e2e tests).
- Local repo `~/nipovpn`, build `~/nipovpn/build/core/nipovpn` (`cmake --build build -j8`).
- Local end-to-end bench (server + agents + origin on this Mac, no VPS needed):
  `/tmp/nipo-venv/bin/python /tmp/local-e2e.py`. For the WAN-like netem setup see
  the section above.
- No PR opened yet: https://github.com/mraghakhani/nipovpn/pull/new/fix/server-thread-wedge

## How the system fits together

- Server: `nipovpn server /etc/nipovpn/config.yaml`, systemd unit `nipovpn-server`,
  TLS on 443, self-signed `/etc/nipovpn/server.crt|.key`, logs `/var/log/nipovpn/`.
- Mac agent: `nipovpn agent ~/nipovpn-agent.yaml`, LaunchAgent
  `~/Library/LaunchAgents/com.nipovpn.agent.plist` (RunAtLoad + KeepAlive),
  listens `127.0.0.1:8080`, logs `~/nipovpn-agent.log` (+ `.stdout.log`, `.stderr.log`).
- Wire protocol: newline/first-line envelope `action\nsession\ndata`; actions
  `request|open|send|close|udpopen|udpsend|udprecv`; inner request hex-encoded,
  AES-GCM (key `sha256(token)`, 12-byte nonce, 16-byte tag), HMAC 32 bytes,
  `BufferSize = 65536`.
- `tunnelEnable: true` (default) relays raw bytes asynchronously — no hex/base64 on
  that path. `tunnelEnable: false` is HTTP polling mode (request/response rounds).
- Request/upload path is hex+base64 expanded (~2.7x); responses are binary.
- `server.bufferSize` sizes UDP drain and polling `recv` only, **not** the TCP relay.

## Tests

```bash
/tmp/nipo-venv/bin/python tests/e2e.py --binary build/core/nipovpn            # full suite
/tmp/nipo-venv/bin/python tests/e2e.py --binary build/core/nipovpn -k "nagle" -k "slow reader"
```

- Result on current branch: **97 passed, 22 failed, 0 known bugs, 4 known bugs passing** (~107 s).
- All 22 failures are the known macOS UDP `EMSGSIZE` environment issue, plus the
  "traffic setting" family; no non-UDP failures.
- Pristine v3.2.0 baseline for comparison: 78 passed / 36 failed.
- `/tmp/nipo-venv` had to be created fresh once; installing PyYAML needed the proxy
  env vars unset.
- Tests must discriminate: every regression test here was proven to fail on a
  targeted revert before being accepted.

## Committed server fix (`bb2bb70`)

Root cause of the original wedge: synchronous TLS handshakes and blocking socket
reads occupied all workers while timers and signal handlers shared their
`io_context`, so timeouts never fired and SIGTERM could not stop the process.

- Dedicated timer `io_context` + thread (`core/src/timercontext.hpp|.cpp`).
- Async TLS accept handshake; forced socket shutdown; `emergencyShutdown()`.
- Shutdown ordering: cancel signals -> stop io_context -> force-shutdown live
  connections -> drain timer handlers (avoids static-destruction use-after-free).
- Race-safe connection registry.
- Unauthenticated server decoy bodies capped at 256 MiB
  (`MaxServerBodyBytes`), rejected before allocation; agent paths uncapped.
- `parser.body_limit(boost::none)` — Beast's 1 MiB default removed.
- One shared HTTP body reader (`readRemainingHttpBodyImpl` in `core/src/http_utils.hpp`):
  zero-copy `string_view`, real chunked framing with trailers/extensions, malformed
  size rejection, close-delimited handling, 64 KiB incremental reads, no
  announced-length pre-allocation.
- `TCPClient::doReadServer(bool expectBody)`: split headers/bodies, interim `1xx`,
  coalesced final responses, HEAD/204/304, idle-timeout re-arming.
- Lengthless replies are treated as bodyless only when keep-alive is explicitly
  promised (`Connection`/`Proxy-Connection`, `close` wins on either).
- Bounded first-payload-byte wait = `general.timeout * 30` (5 min at timeout 10).

## Performance work (current uncommitted->committed change)

1. `TCP_NODELAY` on every relayed TCP socket (accepted sockets in `tcpserver.cpp`,
   outbound plain/TLS lowest-layer sockets in `tcpclient.cpp`). Errors ignored.
2. Progress-based write deadline instead of one deadline spanning a whole write:
   sliced 16 KiB writes (`WriteSliceBytes`), `asyncWriteBuffer`/`writeBufferChunk`,
   `bytesWritten_`/`writeInFlight_`, kernel unsent-byte inspection via
   `TCPConnection::unsentBytes()` (macOS `SO_NWRITE`, Linux `SIOCOUTQ`), and
   `onTimeout()` re-arming while the send queue still drains, plus one bounded
   `drainGrace_` window after it empties. `onTimeout()` runs on the timer thread,
   so every use of the timer object (`resetTimeout()`, `cancelTimeout()`, and the
   two direct `timeout_.cancel()` calls in the shutdown paths) and `unsentBytes()`
   hold `shutdownMutex_`. The re-arm must NOT go through the connection's strand:
   the worker is often blocked in a synchronous read, and a re-arm queued behind
   it would never run, leaving the connection without any deadline. Regression
   test: `a stalled request after a slow read is still cut off`.
   On Windows `unsentBytes()` returns 0 (no queue query wired up), so the drain
   wait is off there.
3. Pipelined relay: written, measured, then **dropped**. It kept one read in flight
   while writes drained (3 x 64 KiB buffers per direction, serialized writes).
   Local measurement showed a consistent ~23% tunnel throughput loss on loopback
   (699-705 vs 901-927 MB/s) with no gain in polling mode, and exact parity on a
   simulated WAN link (90 ms one way + 5 MB/s cap: 3.71 vs 3.72 MB/s median). The
   WAN condition that would make it pay off could not be reproduced locally, so
   the four relay functions are back to the simple read->write loops.

## Measurements behind these decisions

- Route: RTT ~180-200 ms to us9; throughput is extremely volatile, so only
  interleaved same-window A/B comparisons mean anything. External origins
  (Cloudflare, OVH) throttle; prefer a loopback origin on the server.
- Server direct from VPS: 147-184 MB/s. Server CPU during transfer 0-5% of one core.
  Mac agent CPU 0.4-4.5%. Neither side is CPU bound.
- Raw iperf3 Mac<->us9: 103 Mbps single stream when healthy, 7.77 Mbps upload;
  same route later degraded to 1.75-4.2 Mbps. Tunnel 16-64 Mbps, sometimes beating
  raw TCP. So the tunnel is not the only bottleneck.
- Pipelining hypothesis evidence: `rwnd_limited` 20-36%, `notsent` ~450-700 KB,
  raw TCP 48.7-75.8 Mbps while tunnel bulk was 0.30-1.54 MB/s in the same window,
  four parallel tunnel streams scaled only ~1.8x.
- `TCP_NODELAY` A/B (isolated server on :8443, agent on :8092, 4 interleaved rounds
  of 30 tiny requests): p50 205 -> 196 ms, p90 408-422 -> 210-267 ms, outliers
  8-11/30 -> 0-2/30. Bulk 10 MB throughput unchanged within noise. It is a latency
  fix, not a throughput fix; expected cost is slightly more small packets.
- Real receive-window stall proof: an 8 MiB plain-HTTP response read slowly for 3 s
  with `general.timeout: 1` lost 1.5-1.8 MB on the pre-fix code (3/3 runs) and
  passes 5/5 with the fix. The old code armed one deadline for the whole response;
  agent side was the one truncating (server timeout 1 / agent 60 passed, server 60 /
  agent 1 failed).
- Pipelining A/B over the WAN (agent-side only, same server, nodejs.org 41.9 MB,
  interleaved pairs): 2.3-6.3 MB/s with no consistent winner in 4 pairs; an 8-pair
  follow-up was aborted. Route noise dominates at 180 ms RTT.
- Pipelining was dropped on the local evidence above. The pipelining hypothesis
  rested on agent-side `rwnd_limited` 20-36% on the real path; with the relay back
  to simple loops, the real-server A/B (agent-side only) is still worth doing:
  loopback and the simulated link cannot reproduce kernel receive-window pressure
  on the agent's own socket.

## Infrastructure

- VPS: `us9` -> `207.148.26.138` (Hostinger), Debian 13.8 x86_64, 1 vCPU, root,
  key `~/.ssh/hetzner-de`, ssh config `~/.ssh/personal-config`.
  `ssh -F ~/.ssh/personal-config us9`
- Server build tree on the VPS: `/root/nipovpn-src`, binary
  `/root/nipovpn-src/build/core/nipovpn`, deployed to `/usr/bin/nipovpn`.
- Portable Arch build tree on the VPS: `/root/nipovpn-portable`.
- Production config `/etc/nipovpn/config.yaml`: `timeout: 10`,
  `server.threads: 4` (raised from 2; raises plain-HTTP polling concurrency),
  agent `threads: 16`, agent `protocol: socks5`.
- Deployed server right now = built from `6129cbf` (same code as `cc5c1b9`),
  source `/root/nipovpn-src-perf`, installed 2026-12-17. It has `TCP_NODELAY`,
  the progress-based write deadline and the Linux `SIOCOUTQ` fix.
- Verified after the deploy: exit IP `207.148.26.138`; 25.5 MB download through
  the tunnel with SHA-256 equal to the published checksum; 20
  `TCP_NODELAY enabled` lines in the server log (accepted sockets and outbound
  sockets) during a temporary DEBUG window, after which `logLevel` went back to
  INFO. `/var/log/nipovpn/nipovpn.log` was truncated for that check.
- Real-path A/B after the deploy (2026-12-17): two isolated servers on us9
  (8443 = current build, 8444 = same source with `no_delay(false)`), two agents
  on the Mac (8092 current, 8093 same source with `no_delay(false)`), origin on
  the VPS loopback, tiny plain-HTTP requests interleaved in the same time window.
  Window 1 (3 x 30 per side): NODELAY p50 663 ms / p90 2038 ms / 15 outliers of
  90, Nagle p50 884 ms / p90 2647 ms / 23 outliers of 89 (1 failed request).
  Window 2 (2 x 30 per side): NODELAY p50 625 ms / p90 1143 ms / 4 outliers of
  60, Nagle p50 890 ms / p90 2486 ms / 8 outliers of 60. So the server-side
  `TCP_NODELAY` is worth roughly 25-30 % on p50 and much more on p90. Absolute
  numbers are far above the earlier 200 ms p50 because every request here opens
  a new tunnel connection, and the route was slow during these windows.
  The pre-performance build (`bb2bb70`) dropped a connection under the same
  pattern ("stream truncated" on the agent side); it was not used for the
  numbers. Temporary UFW rules for 8443/8444 from the Mac's IP were removed
  afterwards; `/root/nipo-ab` is deleted.
- Rollback, newest first: `cp /usr/bin/nipovpn.bb2bb70.bak /usr/bin/nipovpn`
  (previous build, no performance work), then
  `cp /usr/bin/nipovpn.v3.2.0.bak /usr/bin/nipovpn` (pristine v3.2.0); both need
  `systemctl restart nipovpn-server`. Config rollback:
  `/etc/nipovpn/config.yaml.bak-threads2`.
- UFW has no leftover test rules (5201 and 8443 were removed).
- Mac test/proxy env: `HTTP_PROXY`/`HTTPS_PROXY=http://127.0.0.1:10808`, `NO_PROXY`
  includes `127.0.0.1`, `.ir`, `.blubank.ai`, `.websocat.com`. macOS system proxies
  are disabled. Override inherited `no_proxy` when intentionally sending loopback
  targets through the agent.
- Arch deliverable: `~/Downloads/nipovpn-linux-amd64` (28.1 MB,
  SHA-256 `4bc56f3c6318c493a14cb0ff5ecbd27c4283e31cb162b1ec47d016869584e5ae`),
  built from `cc5c1b9` (has `TCP_NODELAY`, the progress deadline and the Linux
  `SIOCOUTQ` fix). The previous build is kept as
  `~/Downloads/nipovpn-linux-amd64.old-bb2bb70`. Config
  `~/Downloads/nipovpn-agent-arch.yaml`, unit `~/Downloads/nipovpn-agent.service`
  (binary to `/usr/local/bin/nipovpn`, config to `/etc/nipovpn/agent.yaml`).
  Needs only `libssl.so.3`, `libcrypto.so.3`, `libz.so.1`, `libzstd.so.1`,
  `libstdc++`, glibc <= 2.41; yaml-cpp and boost_regex are static because Debian
  ships `libyaml-cpp.so.0.8` and Arch `0.9` (ABI mismatch). Smoke-tested in a
  container: plain HTTP proxy request, 8 MiB download with matching SHA-256, both
  processes exit 0 on SIGTERM. **Not yet confirmed running on the Arch box.**
  Build recipe (amd64, emulated on the Mac): Debian 13 image, deps through
  `http_proxy=http://host.docker.internal:10808`, a shim
  `yaml-cpp-config.cmake` pointing `YAML_CPP_LIBRARIES` at `libyaml-cpp.a`, and
  `-DBoost_USE_STATIC_LIBS=ON`. Debian 12 is too old: its Boost 1.74 has no
  `error_code::what()`, which `core/src/http.cpp` uses.

## Open problems / things to be careful about

- **SSH to `us9` stopped working** during this session: the key
  `~/.ssh/hetzner-de` (RSA `SHA256:L6c54bcYO7i+sMS9GRIqkJQ7iPyNQwTPZVkL+YKHbYA`) is
  offered and rejected with `Permission denied (publickey,password)`. The server
  itself is fine — the tunnel still exits through `207.148.26.138` and 443 serves.
  Likely the key was removed from `/root/.ssh/authorized_keys`, or the provider
  console changed auth. Fix via the provider's web console / rescue shell.
- SSH to `us9` works again (checked 2026-12-17), and the server build is deployed
  and verified. The pipelining experiment stays dropped; nothing else is pending
  on the server.
- Pre-existing bug, identical on pristine v3.2.0: if the origin dies mid-body, the
  client waits until its own timeout before failing. Not fixed, deliberately.
- macOS UDP paths cannot be tested here (23 UDP tests fail with `EMSGSIZE` on both
  fixed and pristine builds). Windows is untested. The Linux build now compiles and
  runs in a container (see the netem section); `SIOCOUTQ` is exercised there.
- macOS receive-buffer autotuning could not be tested (`sudo` needs a password).
  Sysctls: `recvspace/sendspace 131072`, `autorcvbufmax/autosndbufmax 4194304`.
- `TCP_NODELAY` was only measured with both sides changed together; which side
  matters was not isolated.
- `addContentLength()` still makes a transient copy of the body, deferred.
- Server decoy-body cap is 256 MiB (~95 MiB inner upload after the ~2.7x envelope).
- A future Debian package upgrade will overwrite `/usr/bin/nipovpn`; there is no
  guard yet.
- Server is systemd, not Docker. Docker was only tried as a build environment and
  abandoned (OrbStack registry RBAC, ECR rate limits).

## Suggested next steps

1. Regain SSH access to `us9`, then build and deploy the performance commit:
   sync the tree, `cmake -S . -B build -DCMAKE_BUILD_TYPE=Release`,
   `cmake --build build --target nipovpn`, install to `/usr/bin/nipovpn`, restart
   the service, and re-verify tunnel exit IP + a large transfer.
2. Re-run the interleaved WAN A/B (pipelined vs non-pipelined agent, and
   pre/post-deploy server) with more pairs and a loopback origin on the server, so
   route noise stops dominating.
3. Open the PR (or merge) once the user asks; nothing has been merged to upstream.
4. Confirm the Arch binary under `nipovpn-agent.service`; check that
   `agent.protocol` is `mixed` or `http` when testing an HTTP proxy.
5. Optional hardening: guard against package upgrades overwriting `/usr/bin/nipovpn`;
   fix the origin-died-mid-body hang; test the Linux `SIOCOUTQ` path.

## Local end-to-end bench (no SSH needed)

Two scripts run the whole stack on this Mac — real server binary, real agents, a
local origin — so changes can be validated before touching the VPS:

- `/tmp/local-e2e.py` starts a server plus two agents (tunnel and polling mode),
  then checks integrity on 64 MiB and 8 MiB downloads, an 8 MiB upload, small-request
  latency, interleaved throughput, and four concurrent streams. It also runs a
  second agent built from any other binary (it defaults to `/tmp/nipovpn-nopipe`)
  so builds can be compared side by side. Result on the current tree: all checks
  pass, ~945 MB/s tunnel on loopback.
- `/tmp/local-ab-wan.py` puts a delay + rate-cap TCP proxy between each agent and
  the server (default 90 ms one way, 5 MB/s per direction) to imitate a WAN link
  for relay A/B measurements.

Copy them somewhere permanent if they are still useful; they live in `/tmp`.

## WAN-like test setup (kernel netem, no sudo, no VPS)

Loopback cannot show Nagle or receive-window behaviour, because ACKs come back in
microseconds. A userspace proxy does not help either: it delays bytes, but the
kernel ACKs the tunnel's TCP locally. What works is kernel-level netem between the
agent and the server.

Docker on this Mac is OrbStack, images are local (`nipovpn-wan`, built from
`python:3.13-alpine` plus `build-base cmake boost-dev yaml-cpp-dev openssl-dev
linux-headers iproute2 iputils bash`). Container package installs MUST go through
the host proxy or they hang:

    docker build --build-arg http_proxy=http://host.docker.internal:10808 \
                 --build-arg https_proxy=http://host.docker.internal:10808 ...

`curl` cannot be installed from apk through that proxy (its dep mirrors refuse),
so the test clients use Python sockets instead.

Topology inside one privileged container:

    default ns: client + agent  --- v_host ~ netem 90ms/40mbit ~ v_srv ---  srv ns: server + origin

- `ip netns add srv`, veth pair `v_host` (10.0.0.2, default ns) <-> `v_srv`
  (10.0.0.1, `srv` ns), `tc qdisc add dev ... root netem delay 90ms rate 40mbit`
  on both ends, `ping` shows ~180-250 ms RTT.
- Server runs inside `srv` ns on 10.0.0.1:8443, origin on 127.0.0.1:9000 in the
  same ns; agents and the client run in the default ns on 127.0.0.1.
- Configs must contain BOTH `server` and `agent` blocks, otherwise the validator
  fails with "invalid node"; the banking/polling sample config is the safe source.
- The origin must parse absolute-URI request lines (`urlsplit`), because a plain
  HTTP proxy request is `GET http://host/path HTTP/1.1`.
- Stop reading a response at `Content-Length`; waiting for EOF costs one
  `general.timeout` (10 s) and will be mistaken for slowness.

Results on this link (Linux binaries built in the container):

| Measurement | Result |
| --- | --- |
| raw TCP link | 2.56 MB/s (cap 5 MB/s, 180 ms RTT) |
| tunnel tls+aes | 2.34 MB/s |
| tunnel aes only | 2.57 MB/s |
| tunnel tls only | 2.51 MB/s |
| tunnel plain | 2.66 MB/s |
| poll tls+aes | 2.47 MB/s |
| tiny request, `TCP_NODELAY` | p50 571 ms |
| tiny request, Nagle | p50 758 ms |

The Nagle difference is one RTT, exactly the effect measured on the real path.
TLS and AES cost nothing measurable. Before the 10 s EOF bug in the client was
found, the tunnel looked like 0.62 MB/s against a 2.56 MB/s link — a fake
regression; check the client before blaming the relay.

Scripts: `/tmp/nipo-netem-test.py`, `/tmp/netem-matrix.py` (copies in
`~/Downloads/`). Building the Linux binary in a container also caught that the
`SIOCOUTQ` branch did not compile on Linux (missing `<linux/sockios.h>`), now
fixed in `core/src/tcpconnection.cpp`.

## Gotchas that cost time

- `pkill -f` over SSH can match and kill the SSH session itself — use exact PIDs.
- GitHub push needs `git -c credential.helper='!gh auth git-credential'` with the
  proxy env vars unset (osxkeychain path fails).
- macOS DYLD interposition does not reliably intercept Boost.Asio `accept`/`connect`;
  use real experimental binaries for socket-option A/B.
- Keep the experimental server/agent on separate ports (:8443 / :8092) and re-check
  `lsof -nP -iTCP:<port> -sTCP:LISTEN` before measuring.
