#!/usr/bin/env python3
"""Comprehensive tests for std.web, zero-copy std.http (ConnWriter/HttpRouter io), and std.tls HTTP client.

Covers:
  1. Zero-socket in-process std.web unit tests (--forbid-unsafe --check-leaks --report-allocs):
     - --max-allocs 0 gate on parse_byte_range
     - Steady-state 0-alloc proof (alloc_scope_begin + heap_alloc_count) on RoutePattern.match_into & App.match_route
     - Typed routing (/users/:id/posts/:post_id, /files/*rest), groups, 404/405, WebError `?` ergonomics
     - Query, headers, multiple Set-Cookie, JSON duplicate-key rejection, form_params, bounded multipart
     - static_dir: 200, ETag/304, Range/206/416, ../ and O_NOFOLLOW symlink escape rejection
     - Response.stream & app.sse in-process
     - Built-in middlewares: security_headers(strict), cors (preflight + *+credentials rejection),
       csrf_guard (sign/verify/double-submit/Sec-Fetch-Site), rate_limit (429), request_log
  2. Live TCP E2E (@forbid(unsafe), --features leak-check, 0 heap leaks):
     - Zero-copy sendfile 64 KiB download + Range 206 partial content + ETag 304
     - Live multi-Set-Cookie headers, chunked streaming, SSE stream, WebSocket /ws/:room
     - HttpRouter.get_io / post_io / dispatch_io
     - std.tls http_request_headers + HttpClientConfig: custom headers, 64 KiB body, redirect chain,
       max_redirects & max_response_bytes caps, cross-origin Authorization/Cookie stripping
     - App.listen() graceful SIGTERM shutdown
"""
import argparse
import base64
import hashlib
import http.client
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
PASS = 0
FAIL = 0


def check(cond: bool, name: str, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail[:1000]}")


def run_cmd(cmd, cwd=None, env=None, timeout=90):
    return subprocess.run(
        [str(x) for x in cmd],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def ws_handshake_and_echo(host: str, port: int, path: str, msg: str) -> str:
    key = base64.b64encode(os.urandom(16)).decode()
    sock = socket.create_connection((host, port), timeout=10)
    try:
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode()
        sock.sendall(req)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            assert chunk, "ws handshake closed"
            buf += chunk
        assert b"101 Switching Protocols" in buf, buf

        # Send masked text frame
        payload = msg.encode()
        mask = os.urandom(4)
        masked = bytes(payload[i] ^ mask[i % 4] for i in range(len(payload)))
        hdr = bytes([0x81, 0x80 | len(payload)]) + mask
        sock.sendall(hdr + masked)

        # Read server unmasked text frame
        rest = buf.split(b"\r\n\r\n", 1)[1]
        while len(rest) < 2:
            rest += sock.recv(4096)
        b0, b1 = rest[0], rest[1]
        assert (b0 & 0x0F) == 1, f"expected text frame, got op={b0 & 0x0F}"
        plen = b1 & 0x7F
        off = 2
        if plen == 126:
            while len(rest) < 4:
                rest += sock.recv(4096)
            plen = struct.unpack("!H", rest[2:4])[0]
            off = 4
        while len(rest) < off + plen:
            rest += sock.recv(4096)
        reply = rest[off : off + plen].decode()

        # Send close frame
        cmask = os.urandom(4)
        cp = struct.pack("!H", 1000)
        cm = bytes(cp[i] ^ cmask[i % 4] for i in range(2))
        sock.sendall(bytes([0x88, 0x82]) + cmask + cm)
        return reply
    finally:
        sock.close()


def test_section_1_in_process(compiler: Path, td: Path) -> None:
    print("\n=== Section 1: std.web In-Process Tests, Middleware & Zero-Alloc Route Matching ===")

    static_root = td / "public"
    static_root.mkdir(parents=True, exist_ok=True)
    secret_outside = td / "secret.txt"
    secret_outside.write_text("TOP_SECRET_OUTSIDE", encoding="utf-8")
    (static_root / "hello.txt").write_text("0123456789abcdefghijklmnopqrstuvwxyz", encoding="utf-8")
    (static_root / "index.html").write_text("<h1>Index</h1>", encoding="utf-8")
    os.symlink(secret_outside, static_root / "evil_link.txt")

    unit_src = f'''@forbid(unsafe)
module test_web_unit

use std.web (
  App, Context, Response, WebError, SetCookie, SameSite,
  StaticConfig, SecurityHeaders, CorsConfig, Middleware, BeforeAction,
  RoutePattern, ParamSpan, ChunkWriter, SseWriter,
  parse_byte_range, find_cookie, parse_form_urlencoded, parse_multipart, csrf_sign_token, csrf_verify_token,
  security_headers, cors, csrf_guard, rate_limit, request_log
)
use std.http (HttpRouter, HttpRequest, HttpResponse, http_response_text)
use std.log (Logger, LOG_INFO)
use std.rt (heap_alloc_count, alloc_scope_begin, alloc_scope_end, alloc_scope_allocs)

test "zero_alloc_byte_range_parsing" {{
  let h1 = "bytes=0-9"
  let r1 = parse_byte_range(h1, 100u64) else panic("r1")
  assert r1.satisfiable && r1.start == 0u64 && r1.end == 9u64 && r1.length() == 10u64

  let h2 = "bytes=90-"
  let r2 = parse_byte_range(h2, 100u64) else panic("r2")
  assert r2.satisfiable && r2.start == 90u64 && r2.end == 99u64 && r2.length() == 10u64

  let h3 = "bytes=-15"
  let r3 = parse_byte_range(h3, 100u64) else panic("r3")
  assert r3.satisfiable && r3.start == 85u64 && r3.end == 99u64 && r3.length() == 15u64

  let h4 = "bytes=200-300"
  let r4 = parse_byte_range(h4, 100u64) else panic("r4")
  assert !r4.satisfiable

  let h5 = "items=0-5"
  assert parse_byte_range(h5, 100u64).is_none()
}}

test "steady_state_zero_alloc_route_matching" {{
  let pat_user = RoutePattern.compile("/users/:id/posts/:post_id")
  let pat_files = RoutePattern.compile("/files/*rest")

  var app = App.new()
  (inout app).get("/health", fn(_ctx: Context) io fails WebError -> Response {{ Response.ok("ok") }})
  (inout app).get("/users/:id/posts/:post_id", fn(_ctx: Context) io fails WebError -> Response {{ Response.ok("u") }})
  (inout app).get("/files/*rest", fn(_ctx: Context) io fails WebError -> Response {{ Response.ok("f") }})

  let p_user = "/users/42/posts/99"
  let p_file = "/files/a/b/c.mp4"
  let p_miss = "/unknown/path"
  var spans: [ParamSpan; 8] = [
    ParamSpan.empty(), ParamSpan.empty(), ParamSpan.empty(), ParamSpan.empty(),
    ParamSpan.empty(), ParamSpan.empty(), ParamSpan.empty(), ParamSpan.empty()
  ]

  let scoped = alloc_scope_begin(0u64, 0u64)
  let before = heap_alloc_count()
  for _ in 0..500 {{
    let c1 = pat_user.match_into(p_user, inout spans) else panic("match user")
    assert c1 == 2usize
    assert spans[0usize].start == 7usize && spans[0usize].end == 9usize
    assert spans[1usize].start == 16usize && spans[1usize].end == 18usize

    let c2 = pat_files.match_into(p_file, inout spans) else panic("match files")
    assert c2 == 1usize
    assert spans[0usize].start == 7usize && spans[0usize].end == 16usize

    let m1 = app.match_route("GET", p_user)
    assert m1.matched && m1.param_count == 2usize
    let m2 = app.match_route("POST", p_user)
    assert !m2.matched && m2.path_matched
    let m3 = app.match_route("GET", p_miss)
    assert !m3.matched && !m3.path_matched
  }}
  let delta = heap_alloc_count() - before
  if scoped == 1u64 {{
    let bytes = alloc_scope_end()
    assert bytes == 0u64 && alloc_scope_allocs() == 0u64
  }}
  assert delta == 0u64
}}

test "web_routing_groups_params_cookies_forms_multipart_json" {{
  var app = App.new()
  app = app.group("/api/v1", fn(g0: App) io -> App {{
    var g = g0
    (inout g).get("/users/:id/posts/:post_id", fn(ctx: Context) io fails WebError -> Response {{
      let uid = ctx.param_int("id")?
      let pid = ctx.param_u64("post_id")?
      let lim = ctx.query_int("limit", 10)?
      let verb = ctx.query_bool("verbose", false)
      let c1 = SetCookie.new("sid", "abc123").with_same_site(SameSite.Strict).with_max_age(3600)
      let c2 = SetCookie.new("theme", "dark").with_http_only(false).with_same_site(SameSite.Lax)
      let body = uid.to_string() + ":" + pid.to_string() + ":" + lim.to_string() + ":" + (if verb {{ "1" }} else {{ "0" }})
      Response.ok(body).with_cookie(c1).with_cookie(c2)
    }})
    (inout g).post("/echo-json", fn(ctx: Context) io fails WebError -> Response {{
      let doc = ctx.json_doc(256usize)?
      let name = match doc.obj_get(doc.root, "name") {{
        .some(nid) {{ doc.as_str(nid).unwrap_or("anon") }}
        .none {{ "anon" }}
      }}
      Response.json_raw(200, "{{\\\"hello\\\":\\\"" + name + "\\\"}}")
    }})
    (inout g).post("/form", fn(ctx: Context) io fails WebError -> Response {{
      let fm = ctx.form_params(32usize)?
      Response.ok(fm.get("user").unwrap_or("") + "|" + fm.get("msg").unwrap_or(""))
    }})
    (inout g).post("/upload", fn(ctx: Context) io fails WebError -> Response {{
      let parts = ctx.multipart(8usize, 4096usize)?
      assert parts.len() == 2usize
      Response.ok(parts[0usize].name + "=" + parts[0usize].text() + ";" + parts[1usize].filename + "=" + parts[1usize].text())
    }})
    g
  }})
  (inout app).get("/files/*rest", fn(ctx: Context) io fails WebError -> Response {{
    Response.ok("rest=" + ctx.param_str("rest").unwrap_or(""))
  }})

  // Route match with typed params + query + multiple Set-Cookie
  let r1 = app.test_get("/api/v1/users/42/posts/77?limit=25&verbose=true")
  assert r1.status == 200
  assert r1.body_text() == "42:77:25:1"
  let scs = r1.header_values("Set-Cookie")
  assert scs.len() == 2usize
  assert scs[0usize].contains("sid=abc123") && scs[0usize].contains("HttpOnly") && scs[0usize].contains("SameSite=Strict")
  assert scs[1usize].contains("theme=dark") && scs[1usize].contains("SameSite=Lax")

  // Invalid typed param returns 400 WebError cleanly
  let r_bad_id = app.test_get("/api/v1/users/notanint/posts/1")
  assert r_bad_id.status == 400

  // Wildcard capture
  let r_wild = app.test_get("/files/dir/sub/clip.mp4")
  assert r_wild.status == 200 && r_wild.body_text() == "rest=dir/sub/clip.mp4"

  // 404 & 405
  let r404 = app.test_get("/does/not/exist")
  assert r404.status == 404
  let r405 = app.test_post_json("/files/a.txt", "{{}}")
  assert r405.status == 405

  // JSON valid + duplicate-key rejection
  let rj = app.test_post_json("/api/v1/echo-json", "{{\\\"name\\\":\\\"sweat\\\"}}")
  assert rj.status == 200 && rj.body_text().contains("sweat")
  let rj_dup = app.test_post_json("/api/v1/echo-json", "{{\\\"name\\\":\\\"a\\\",\\\"name\\\":\\\"b\\\"}}")
  assert rj_dup.status == 400

  // URL-encoded form
  var fh: Map[String, String] = Map.empty()
  (inout fh).set("Content-Type", "application/x-www-form-urlencoded")
  let rf = app.test_request("POST", "/api/v1/form", fh, "user=alice&msg=hello+world%21")
  assert rf.status == 200 && rf.body_text() == "alice|hello world!"

  // Bounded multipart/form-data
  var mh: Map[String, String] = Map.empty()
  (inout mh).set("Content-Type", "multipart/form-data; boundary=BOUND123")
  let mbody = "--BOUND123\\r\\nContent-Disposition: form-data; name=\\\"title\\\"\\r\\n\\r\\ndemo\\r\\n--BOUND123\\r\\nContent-Disposition: form-data; name=\\\"file\\\"; filename=\\\"note.txt\\\"\\r\\nContent-Type: text/plain\\r\\n\\r\\nhello-file\\r\\n--BOUND123--\\r\\n"
  let rm = app.test_request("POST", "/api/v1/upload", mh, mbody)
  assert rm.status == 200 && rm.body_text() == "title=demo;note.txt=hello-file"

  // Regression: header injection & cookie scoping guards
  let r_hdr = Response.ok("ok")
    .with_header("X-Good", "val1")
    .with_header("X-Bad\\r\\nInject", "x")
    .with_header("X-Good2", "bad\\r\\nX-Evil: 1")
    .set_header("X-Good", "bad\\r\\noverride")
    .with_cookie(SetCookie.new("a=b", "val"))
    .with_cookie(SetCookie.new("sid", "v").with_path("/admin;bad"))
    .with_cookie(SetCookie.new("sid2", "v").with_domain("example.com;bad"))
  assert r_hdr.header_value("X-Good") == Option.some("val1")
  assert r_hdr.header_value("X-Good2").is_none()
  assert r_hdr.header_values("Set-Cookie").len() == 0usize
  let r_redir_bad = Response.redirect(302, "/ok\\r\\nX-Evil: 1")
  assert r_redir_bad.header_value("Location").is_none()

  // Regression: multipart filename= before name=, missing separator, and incremental form field cap
  let mbody2 = "--B2\\r\\nContent-Disposition: form-data; filename=\\\"evil.txt\\\"; name=\\\"real\\\"\\r\\n\\r\\npayload\\r\\n--B2--\\r\\n"
  let ct2 = "multipart/form-data; boundary=B2"
  let mp2 = parse_multipart(ct2, mbody2, 8usize, 4096usize) else panic("mp2")
  assert mp2.len() == 1usize && mp2[0usize].name == "real" && mp2[0usize].filename == "evil.txt"
  let bad_mp = "--B2\\r\\nContent-Disposition: form-data; name=\\\"a\\\"\\r\\n--B2\\r\\nContent-Disposition: form-data; name=\\\"b\\\"\\r\\n\\r\\nok\\r\\n--B2--\\r\\n"
  assert parse_multipart(ct2, bad_mp, 8usize, 4096usize).is_err()
  let ampers = "a=1&b=2&c=3&d=4&e=5"
  assert parse_form_urlencoded(ampers, 3usize).is_err()

  // Cookie lookup
  let ch = "a=1; session=xyz_99; theme=dark"
  assert find_cookie(ch, "session") == Option.some("xyz_99")
  assert find_cookie(ch, "missing").is_none()
}}

test "web_static_dir_etag_range_and_symlink_traversal" {{
  var app = App.new()
  (inout app).static_dir("/assets", "{static_root}", StaticConfig.range_enabled())

  // Normal file fetch + ETag
  let r0 = app.test_get("/assets/hello.txt")
  assert r0.status == 200
  assert r0.body_text() == "0123456789abcdefghijklmnopqrstuvwxyz"
  let etag = r0.header_value("ETag") else panic("missing ETag")

  // Conditional If-None-Match -> 304 Not Modified
  var h304: Map[String, String] = Map.empty()
  (inout h304).set("If-None-Match", etag)
  let r304 = app.test_request("GET", "/assets/hello.txt", h304, "")
  assert r304.status == 304

  // Range -> 206 Partial Content
  var h206: Map[String, String] = Map.empty()
  (inout h206).set("Range", "bytes=0-9")
  let r206 = app.test_request("GET", "/assets/hello.txt", h206, "")
  assert r206.status == 206
  assert r206.body_text() == "0123456789"
  assert r206.header_value("Content-Range") == Option.some("bytes 0-9/36")

  // Unsatisfiable range -> 416
  var h416: Map[String, String] = Map.empty()
  (inout h416).set("Range", "bytes=500-600")
  let r416 = app.test_request("GET", "/assets/hello.txt", h416, "")
  assert r416.status == 416

  // Directory traversal rejected
  let r_trav = app.test_get("/assets/../secret.txt")
  assert r_trav.status == 400 || r_trav.status == 403 || r_trav.status == 404
  assert !r_trav.body_text().contains("TOP_SECRET")

  // Symlink escape rejected via O_NOFOLLOW
  let r_sym = app.test_get("/assets/evil_link.txt")
  assert r_sym.status == 403 || r_sym.status == 404
  assert !r_sym.body_text().contains("TOP_SECRET")
}}

test "web_stream_sse_and_middlewares" {{
  var app = App.new()
  let secret = "0123456789abcdef0123456789abcdef".as_bytes()
  (inout app).use_middleware(security_headers(SecurityHeaders.strict()))
  (inout app).use_middleware(rate_limit(1u32, 3u32))
  (inout app).use_middleware(cors(CorsConfig.origin("https://app.example").with_credentials(true)))
  (inout app).use_middleware(csrf_guard(secret))
  (inout app).use_middleware(request_log(Logger.new("web-test", LOG_INFO)))

  (inout app).get("/ping", fn(_ctx: Context) io fails WebError -> Response {{ Response.ok("pong") }})
  (inout app).post("/mutate", fn(_ctx: Context) io fails WebError -> Response {{ Response.ok("mutated") }})
  (inout app).get("/stream", fn(_ctx: Context) io fails WebError -> Response {{
    Response.stream(200, "text/plain", fn(w: ChunkWriter) io fails IoError -> Unit {{
      w.write_str("part1-")?
      w.write_str("part2")?
    }})
  }})
  (inout app).sse("/events/:topic", fn(ctx: Context, sse: SseWriter) io -> Unit {{
    let _ = sse.retry_ms(1500u64)
    let _ = sse.comment("hi")
    let _ = sse.send_id_event("1", "tick", ctx.param_str("topic").unwrap_or("x") + "\\nline2")
  }})

  // Security headers + CORS on allowed origin
  var h_ok: Map[String, String] = Map.empty()
  (inout h_ok).set("Origin", "https://app.example")
  let r_ok = app.test_request("GET", "/ping", h_ok, "")
  assert r_ok.status == 200
  assert r_ok.header_value("X-Content-Type-Options") == Option.some("nosniff")
  assert r_ok.header_value("X-Frame-Options") == Option.some("DENY")
  assert r_ok.header_value("Access-Control-Allow-Origin") == Option.some("https://app.example")
  assert r_ok.header_value("Access-Control-Allow-Credentials") == Option.some("true")

  // CORS preflight (no duplicate Vary: Origin!)
  let r_opt = app.test_request("OPTIONS", "/ping", h_ok, "")
  assert r_opt.status == 204
  assert r_opt.header_value("Access-Control-Allow-Origin") == Option.some("https://app.example")
  assert r_opt.header_values("Vary").len() == 1usize

  // CSRF rejects missing token & accepts signed double-submit
  let r_no_csrf = app.test_post_json("/mutate", "{{}}")
  assert r_no_csrf.status == 403
  // Rate limit burst=3 exhausted on 4th request (we did GET, OPTIONS, POST = 3)
  let r_429 = app.test_get("/ping")
  assert r_429.status == 429

  // Separate app without tiny burst to test CSRF success, wildcard+cred CORS rejection, stream & SSE
  var app2 = App.new()
  (inout app2).use_middleware(cors(CorsConfig.origin("*").with_credentials(true)))
  (inout app2).use_middleware(csrf_guard(secret))
  (inout app2).post("/mutate", fn(_ctx: Context) io fails WebError -> Response {{ Response.ok("ok-csrf") }})
  (inout app2).get("/stream", fn(_ctx: Context) io fails WebError -> Response {{
    Response.stream(200, "text/plain", fn(w: ChunkWriter) io fails IoError -> Unit {{
      w.write_str("chunkA+")?
      w.write_bytes("chunkB".as_bytes())?
    }})
  }})
  (inout app2).sse("/events/:topic", fn(ctx: Context, sse: SseWriter) io -> Unit {{
    let _ = sse.retry_ms(2000u64)
    let _ = sse.send_id_event("7", "msg", ctx.param_str("topic").unwrap_or("none") + "\\revent: admin\\rdata: pwned")
  }})

  let tok = csrf_sign_token(secret, "nonce42")
  assert csrf_verify_token(secret, tok)
  assert !csrf_verify_token(secret, tok + "x")

  var h_csrf: Map[String, String] = Map.empty()
  (inout h_csrf).set("Origin", "https://evil.example")
  (inout h_csrf).set("Cookie", "csrf_token=" + tok)
  (inout h_csrf).set("X-CSRF-Token", tok)
  (inout h_csrf).set("Sec-Fetch-Site", "same-origin")
  let r_csrf_ok = app2.test_request("POST", "/mutate", h_csrf, "")
  assert r_csrf_ok.status == 200 && r_csrf_ok.body_text() == "ok-csrf"
  // Wildcard + credentials MUST NOT reflect Access-Control-Allow-Origin
  assert r_csrf_ok.header_value("Access-Control-Allow-Origin").is_none()

  // Cross-site Sec-Fetch-Site rejected even with valid token
  (inout h_csrf).set("Sec-Fetch-Site", "cross-site")
  let r_cross = app2.test_request("POST", "/mutate", h_csrf, "")
  assert r_cross.status == 403

  // Stream & SSE in-process
  let r_st = app2.test_get("/stream")
  assert r_st.status == 200 && r_st.body_text() == "chunkA+chunkB"
  let r_sse = app2.test_get("/events/news")
  assert r_sse.status == 200
  let sse_txt = r_sse.body_text()
  assert !sse_txt.contains("\\r")
  assert sse_txt.contains("retry: 2000") && sse_txt.contains("id: 7") && sse_txt.contains("event: msg")
  assert sse_txt.contains("data: news\\ndata: event: admin\\ndata: data: pwned\\n\\n")

  // HttpRouter io route check
  var router = HttpRouter.new()
  (inout router).get_io("/io", fn(_r: HttpRequest) io -> HttpResponse {{ http_response_text(200, "io-ok") }})
  (inout router).post_io("/io", fn(r: HttpRequest) io -> HttpResponse {{ http_response_text(201, "got:" + r.body) }})
  let em: Map[String, String] = Map.empty()
  let rr1 = router.dispatch_io(HttpRequest(method: "GET", path: "/io", headers: em, body: ""))
  let rr2 = router.dispatch_io(HttpRequest(method: "POST", path: "/io", headers: em, body: "hi"))
  assert rr1.status == 200 && rr1.body == "io-ok"
  assert rr2.status == 201 && rr2.body == "got:hi"
}}

fn main() {{}}
'''
    unit_swt = td / "test_web_unit.swt"
    unit_swt.write_text(unit_src, encoding="utf-8")

    r_all = run_cmd(
        [compiler, "test", unit_swt, "--forbid-unsafe", "--check-leaks", "--report-allocs", "--no-cache", "--human"],
        timeout=120,
    )
    check(
        r_all.returncode == 0 and "5 passed" in r_all.stdout and "0 failed" in r_all.stdout,
        "std.web 5 in-process tests pass under --forbid-unsafe --check-leaks --report-allocs (incl. 0-alloc steady-state route match)",
        r_all.stdout + "\n" + r_all.stderr,
    )

    r_zero = run_cmd(
        [compiler, "test", unit_swt, "--filter", "zero_alloc_byte_range", "--max-allocs", "0", "--forbid-unsafe", "--check-leaks", "--no-cache", "--human"],
        timeout=120,
    )
    check(
        r_zero.returncode == 0 and "1 passed" in r_zero.stdout and "0 failed" in r_zero.stdout,
        "std.web parse_byte_range passes --max-allocs 0 gate",
        r_zero.stdout + "\n" + r_zero.stderr,
    )


def test_section_2_live_tcp_and_client(compiler: Path, td: Path) -> None:
    print("\n=== Section 2: Live std.web Server (sendfile/Range/Chunked/SSE/WS/SIGTERM) & std.tls Client ===")

    pub_dir = td / "live_pub"
    pub_dir.mkdir(parents=True, exist_ok=True)
    big_blob = bytes((i * 37 + 13) & 0xFF for i in range(65536))
    (pub_dir / "clip.bin").write_bytes(big_blob)
    big_sha = hashlib.sha256(big_blob).hexdigest()

    srv_src = f'''@forbid(unsafe)
module live_web_srv

use std.web (App, Context, Response, WebError, SetCookie, SameSite, StaticConfig, ChunkWriter, SseWriter)
use std.ws (WsConn)
use std.thread (AtomicInt)
use std.tls (TlsServerConfig)
use std.io (println)
use std.rt (heap_live_count)

fn run_srv() io fails IoError -> Unit {{
  let stop = AtomicInt.new(0)
  var app = App.new()
  (inout app).static_dir("/dl", "{pub_dir}", StaticConfig.range_enabled())
  (inout app).get("/cookies", fn(_ctx: Context) io fails WebError -> Response {{
    Response.ok("cookies-ok")
      .with_cookie(SetCookie.new("a", "1").with_same_site(SameSite.Strict))
      .with_cookie(SetCookie.new("b", "2").with_same_site(SameSite.Lax))
  }})
  (inout app).get("/echo-auth", fn(ctx: Context) io fails WebError -> Response {{
    let auth = ctx.header("authorization").unwrap_or("NONE")
    let ck = ctx.header("cookie").unwrap_or("NONE")
    let custom = ctx.header("x-custom").unwrap_or("NONE")
    Response.ok("auth=" + auth + "|cookie=" + ck + "|custom=" + custom)
  }})
  (inout app).get("/redir1", fn(_ctx: Context) io fails WebError -> Response {{
    Response.redirect(302, "/redir2")
  }})
  (inout app).get("/redir2", fn(_ctx: Context) io fails WebError -> Response {{
    Response.redirect(307, "/echo-auth")
  }})
  (inout app).get("/redir-loop", fn(_ctx: Context) io fails WebError -> Response {{
    Response.redirect(302, "/redir-loop")
  }})
  (inout app).get("/redir-rel-query", fn(_ctx: Context) io fails WebError -> Response {{
    Response.redirect(302, "/echo-auth?next=https://app.example/home")
  }})
  (inout app).get("/redir-cross/:port", fn(ctx: Context) io fails WebError -> Response {{
    let p = ctx.param_str("port").unwrap_or("80")
    Response.redirect(302, "http://localhost:" + p + "/echo-auth")
  }})
  (inout app).get("/chunked", fn(_ctx: Context) io fails WebError -> Response {{
    Response.stream(200, "text/plain", fn(w: ChunkWriter) io fails IoError -> Unit {{
      w.write_str("alpha-")?
      w.write_str("beta-")?
      w.write_str("gamma")?
    }})
  }})
  (inout app).sse("/sse/:chan", fn(ctx: Context, sse: SseWriter) io -> Unit {{
    let ch = ctx.param_str("chan").unwrap_or("main")
    let _ = sse.retry_ms(1000u64)
    let _ = sse.comment("connected")
    let _ = sse.send_id_event("1", "hello", "chan=" + ch + "\\revent: evil")
    let _ = sse.send_data("bye")
  }})
  (inout app).ws("/ws/:room", fn(ctx: Context, ws0: WsConn) io -> Unit {{
    var ws = ws0
    let room = ctx.param_str("room").unwrap_or("lobby")
    if let m_opt = (inout ws).recv_message() {{
      if let m = m_opt {{
        let _ = (inout ws).send_text("room=" + room + ":" + String.from_bytes(m.data))
      }}
    }}
  }})
  (inout app).post("/_stop", fn(_ctx: Context) io fails WebError -> Response {{
    stop.store(1)
    Response.ok("stopping")
  }})

  let srv = App.bind("127.0.0.1:0")?
  let port = srv.local_port()
  println("PORT=" + port.to_string())
  app.serve_on(srv, false, TlsServerConfig.empty(), stop)?
  srv.close()
}}

fn main() io {{
  match run_srv() {{
    .ok(_) {{}}
    .err(e) {{ panic("live_web_srv failed: " + e.message) }}
  }}
  if heap_live_count() == 0 {{
    println("LIVE_WEB_LEAK_FREE=1")
  }} else {{
    panic("leaked blocks: " + heap_live_count().to_string())
  }}
}}
'''
    srv_swt = td / "live_web_srv.swt"
    srv_bin = td / "live_web_srv"
    srv_swt.write_text(srv_src, encoding="utf-8")
    rb = run_cmd(
        [compiler, "build", srv_swt, "--forbid-unsafe", "--features", "leak-check", "--no-cache", "--human", "-o", srv_bin],
        timeout=90,
    )
    check(rb.returncode == 0, "live std.web server builds under --forbid-unsafe --features leak-check", rb.stdout + rb.stderr)
    if rb.returncode != 0:
        return

    # Spawn with SIGPIPE=SIG_DFL (normal non-Python process behavior) to prove ConnWriter never dies on client disconnect!
    proc = subprocess.Popen(
        [str(srv_bin)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        preexec_fn=lambda: signal.signal(signal.SIGPIPE, signal.SIG_DFL),
    )
    port = None
    try:
        line = proc.stdout.readline().strip()
        assert line.startswith("PORT="), f"unexpected startup line: {line!r}"
        port = int(line.split("=", 1)[1])

        # 0. Regression: abrupt client disconnect mid-sendfile and mid-writev under SIGPIPE=SIG_DFL must NOT kill server!
        for path_rst in ("/dl/clip.bin", "/chunked"):
            s_rst = socket.create_connection(("127.0.0.1", port), timeout=5)
            # SO_LINGER(on=1, linger=0) sends immediate TCP RST on close()
            s_rst.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            s_rst.sendall(f"GET {path_rst} HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n".encode())
            s_rst.close()
        time.sleep(0.05)
        check(proc.poll() is None, "live server survives abrupt client RST under SIGPIPE=SIG_DFL (no SIGPIPE crash)")

        # 1. Zero-copy sendfile full download + Range 206 + ETag 304
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("GET", "/dl/clip.bin")
        r_full = conn.getresponse()
        data_full = r_full.read()
        etag = r_full.getheader("ETag")
        check(
            r_full.status == 200
            and hashlib.sha256(data_full).hexdigest() == big_sha
            and r_full.getheader("X-Content-Type-Options") == "nosniff",
            "live sendfile 64 KiB download exact SHA-256 + default security headers",
            f"status={r_full.status} len={len(data_full)}",
        )

        conn.request("GET", "/dl/clip.bin", headers={"Range": "bytes=1024-2047"})
        r_rng = conn.getresponse()
        data_rng = r_rng.read()
        check(
            r_rng.status == 206
            and data_rng == big_blob[1024:2048]
            and r_rng.getheader("Content-Range") == "bytes 1024-2047/65536",
            "live sendfile Range: bytes=1024-2047 -> 206 Partial Content",
            f"status={r_rng.status} cr={r_rng.getheader('Content-Range')} len={len(data_rng)}",
        )

        conn.request("GET", "/dl/clip.bin", headers={"If-None-Match": etag})
        r_304 = conn.getresponse()
        _ = r_304.read()
        check(r_304.status == 304, "live conditional If-None-Match -> 304 Not Modified")

        # 2. Multiple Set-Cookie headers on wire
        conn.request("GET", "/cookies")
        r_ck = conn.getresponse()
        _ = r_ck.read()
        ck_hdrs = r_ck.headers.get_all("Set-Cookie") or []
        check(len(ck_hdrs) == 2 and "a=1" in ck_hdrs[0] and "b=2" in ck_hdrs[1], "live multi-Set-Cookie emitted cleanly", str(ck_hdrs))

        # 3. Live chunked streaming
        conn.request("GET", "/chunked")
        r_ch = conn.getresponse()
        body_ch = r_ch.read().decode()
        check(
            r_ch.status == 200 and body_ch == "alpha-beta-gamma" and r_ch.getheader("Transfer-Encoding") == "chunked",
            "live chunked Response.stream delivers exact body",
            f"status={r_ch.status} te={r_ch.getheader('Transfer-Encoding')} body={body_ch!r}",
        )
        conn.close()

        # 4. Live SSE stream
        conn_sse = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn_sse.request("GET", "/sse/sports")
        r_sse = conn_sse.getresponse()
        sse_body = r_sse.read().decode()
        conn_sse.close()
        check(
            r_sse.status == 200
            and "text/event-stream" in (r_sse.getheader("Content-Type") or "")
            and "\r" not in sse_body
            and "retry: 1000\n\n" in sse_body
            and ": connected\n\n" in sse_body
            and "id: 1\nevent: hello\ndata: chan=sports\ndata: event: evil\n\n" in sse_body
            and "data: bye\n\n" in sse_body,
            "live SSE stream emits retry, comment, id/event/data frames and splits bare CR safely",
            sse_body,
        )

        # 5. Live WebSocket /ws/:room
        ws_reply = ws_handshake_and_echo("127.0.0.1", port, "/ws/alpha", "ping-ws")
        check(ws_reply == "room=alpha:ping-ws", "live std.web app.ws('/ws/:room') typed param + echo", ws_reply)

        # 6. Live Sweat std.tls http_request_headers + HttpClientConfig client test!
        client_src = f'''@forbid(unsafe)
module test_http_client_live

use std.tls (TlsConfig)
use std.http (HttpClientConfig, http_request_headers)
use std.io (println)
use std.rt (heap_live_count)

fn run_client() io fails IoError -> Unit {{
  let tcfg: Option[TlsConfig] = Option.none
  let no_redir_cfg = HttpClientConfig.defaults()

  // Safe default: follow_redirects == false returns 302 directly without following
  var hs: Map[String, String] = Map.empty()
  (inout hs).set("Authorization", "Bearer topsecret")
  (inout hs).set("Cookie", "sid=keep")
  (inout hs).set("X-Custom", "sweat-hdr")
  let r0 = http_request_headers("GET", "http://127.0.0.1:{port}/redir1", hs, "", tcfg, no_redir_cfg)?
  assert r0.status == 302

  // With follow_redirects = true: same-origin redirect chain preserves Authorization & custom headers
  var ccfg = HttpClientConfig.defaults()
  ccfg.follow_redirects = true
  let r1 = http_request_headers("GET", "http://127.0.0.1:{port}/redir1", hs, "", tcfg, ccfg)?
  assert r1.status == 200
  assert r1.body == "auth=Bearer topsecret|cookie=sid=keep|custom=sweat-hdr"

  // Relative redirect containing "://" in query string resolves cleanly
  let r_relq = http_request_headers("GET", "http://127.0.0.1:{port}/redir-rel-query", hs, "", tcfg, ccfg)?
  assert r_relq.status == 200 && r_relq.body == "auth=Bearer topsecret|cookie=sid=keep|custom=sweat-hdr"

  // Cross-origin redirect (127.0.0.1 -> localhost) strips Authorization and Cookie!
  let r2 = http_request_headers("GET", "http://127.0.0.1:{port}/redir-cross/{port}", hs, "", tcfg, ccfg)?
  assert r2.status == 200
  assert r2.body == "auth=NONE|cookie=NONE|custom=sweat-hdr"

  // Large 64 KiB body via Bytes accumulator
  let empty_h: Map[String, String] = Map.empty()
  let r_big = http_request_headers("GET", "http://127.0.0.1:{port}/dl/clip.bin", empty_h, "", tcfg, ccfg)?
  assert r_big.status == 200 && r_big.body.len() == 65536usize

  // max_response_bytes enforcement
  var small_cfg = HttpClientConfig.defaults()
  small_cfg.max_response_bytes = 1024usize
  assert http_request_headers("GET", "http://127.0.0.1:{port}/dl/clip.bin", empty_h, "", tcfg, small_cfg).is_err()

  // max_redirects enforcement on loop
  var redir_cfg = HttpClientConfig.defaults()
  redir_cfg.follow_redirects = true
  redir_cfg.max_redirects = 2usize
  assert http_request_headers("GET", "http://127.0.0.1:{port}/redir-loop", empty_h, "", tcfg, redir_cfg).is_err()

  println("HTTP_CLIENT_LIVE_OK=1")
}}

fn main() io {{
  match run_client() {{
    .ok(_) {{}}
    .err(e) {{ panic("client failed: " + e.message) }}
  }}
  if heap_live_count() == 0 {{
    println("HTTP_CLIENT_LEAK_FREE=1")
  }} else {{
    panic("client leaked blocks: " + heap_live_count().to_string())
  }}
}}
'''
        cli_swt = td / "test_http_client_live.swt"
        cli_bin = td / "test_http_client_live"
        cli_swt.write_text(client_src, encoding="utf-8")
        rcb = run_cmd(
            [compiler, "build", cli_swt, "--forbid-unsafe", "--features", "leak-check", "--no-cache", "--human", "-o", cli_bin],
            timeout=90,
        )
        check(rcb.returncode == 0, "http_request_headers client builds under --forbid-unsafe", rcb.stdout + rcb.stderr)
        if rcb.returncode == 0:
            rcr = run_cmd([cli_bin], timeout=30)
            check(
                rcr.returncode == 0 and "HTTP_CLIENT_LIVE_OK=1" in rcr.stdout and "HTTP_CLIENT_LEAK_FREE=1" in rcr.stdout,
                "http_request_headers: custom headers, redirects, cross-origin auth strip, 64 KiB Bytes accum, caps, 0 leaks",
                rcr.stdout + rcr.stderr,
            )

        # Clean shutdown via /_stop
        c_stop = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c_stop.request("POST", "/_stop", body=b"")
        rs = c_stop.getresponse()
        s_body = rs.read()
        check(rs.status == 200 and s_body == b"stopping" and rs.will_close, "live std.web /_stop closes connection cleanly")
        c_stop.close()
    finally:
        try:
            out, err = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, err = proc.communicate()
        check(
            proc.returncode == 0 and "LIVE_WEB_LEAK_FREE=1" in out,
            "live std.web server exited 0 with heap_live_count() == 0",
            f"rc={proc.returncode} out={out!r} err={err!r}",
        )

    # 7. HttpServerConfig max_concurrent_connections cap enforcement
    cap_src = '''@forbid(unsafe)
module cap_srv

use std.web (App, Context, Response, WebError)
use std.http (HttpServerConfig)
use std.thread (AtomicInt)
use std.tls (TlsServerConfig)
use std.time (sleep_ms)
use std.io (println)

fn main() io {
  let stop = AtomicInt.new(0)
  var app = App.new()
  var cfg = HttpServerConfig.new()
  cfg.workers = 4usize
  cfg.max_concurrent_connections = 2usize
  cfg.io_timeout_ms = 2000u64
  (inout app).with_config(cfg)
  (inout app).get("/slow", fn(_ctx: Context) io fails WebError -> Response {
    sleep_ms(300u64)
    Response.ok("done")
  })
  (inout app).post("/_stop", fn(_ctx: Context) io fails WebError -> Response {
    stop.store(1)
    Response.ok("bye")
  })
  let srv = App.bind("127.0.0.1:0") else panic("bind")
  println("PORT=" + srv.local_port().to_string())
  let _ = app.serve_on(srv, false, TlsServerConfig.empty(), stop)
  srv.close()
}
'''
    cap_swt = td / "cap_srv.swt"
    cap_bin = td / "cap_srv"
    cap_swt.write_text(cap_src, encoding="utf-8")
    rcap = run_cmd([compiler, "build", cap_swt, "--forbid-unsafe", "--no-cache", "--human", "-o", cap_bin], timeout=90)
    check(rcap.returncode == 0, "max_concurrent_connections server builds", rcap.stdout + rcap.stderr)
    if rcap.returncode == 0:
        cp = subprocess.Popen([str(cap_bin)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            cline = cp.stdout.readline().strip()
            assert cline.startswith("PORT="), cline
            cport = int(cline.split("=", 1)[1])
            # Hold 2 active connections in /slow so the 3rd exceeds max_concurrent_connections=2
            holders = []
            for _ in range(2):
                s = socket.create_connection(("127.0.0.1", cport), timeout=5)
                s.sendall(b"GET /slow HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n")
                holders.append(s)
            time.sleep(0.08)
            s3 = socket.create_connection(("127.0.0.1", cport), timeout=5)
            s3.sendall(b"GET /slow HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n")
            s3.settimeout(2.0)
            try:
                r3 = s3.recv(1024)
            except OSError:
                r3 = b""
            s3.close()
            # Wait for the 2 allowed connections to finish cleanly
            ok_holders = 0
            for s in holders:
                buf = b""
                while True:
                    ch = s.recv(4096)
                    if not ch:
                        break
                    buf += ch
                if b"200 OK" in buf and b"done" in buf:
                    ok_holders += 1
                s.close()
            check(
                ok_holders == 2 and r3 == b"",
                "HttpServerConfig.max_concurrent_connections=2 serves 2 active and closes 3rd overflow",
                f"ok_holders={ok_holders} r3={r3!r}",
            )
            c_end = http.client.HTTPConnection("127.0.0.1", cport, timeout=5)
            c_end.request("POST", "/_stop", body=b"")
            _ = c_end.getresponse().read()
            c_end.close()
            cp.communicate(timeout=5)
        finally:
            if cp.poll() is None:
                cp.kill()
                cp.wait()

    # 8. App.listen() automatic SIGTERM graceful shutdown test
    sig_port = pick_free_port()
    sig_src = f'''@forbid(unsafe)
module sig_listen_srv

use std.web (App, Context, Response, WebError)
use std.io (println)

fn main() io {{
  var app = App.new()
  (inout app).get("/ok", fn(_ctx: Context) io fails WebError -> Response {{ Response.ok("alive") }})
  match app.listen("127.0.0.1:{sig_port}") {{
    .ok(_) {{ println("SIGTERM_CLEAN=1") }}
    .err(e) {{ panic("listen failed: " + e.message) }}
  }}
}}
'''
    sig_swt = td / "sig_listen_srv.swt"
    sig_bin = td / "sig_listen_srv"
    sig_swt.write_text(sig_src, encoding="utf-8")
    rsb = run_cmd([compiler, "build", sig_swt, "--forbid-unsafe", "--no-cache", "--human", "-o", sig_bin], timeout=90)
    check(rsb.returncode == 0, "App.listen() SIGTERM server compiles", rsb.stdout + rsb.stderr)
    if rsb.returncode == 0:
        sp = subprocess.Popen([str(sig_bin)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            ready = False
            for _ in range(40):
                try:
                    c = http.client.HTTPConnection("127.0.0.1", sig_port, timeout=1)
                    c.request("GET", "/ok")
                    r = c.getresponse()
                    if r.status == 200 and r.read() == b"alive":
                        ready = True
                    c.close()
                    if ready:
                        break
                except OSError:
                    time.sleep(0.05)
            check(ready, "App.listen() accepts HTTP requests")
            sp.send_signal(signal.SIGTERM)
            out_s, err_s = sp.communicate(timeout=5)
            check(
                sp.returncode == 0 and "SIGTERM_CLEAN=1" in out_s,
                "App.listen() exits cleanly on SIGTERM via SignalFd",
                f"rc={sp.returncode} out={out_s!r} err={err_s!r}",
            )
        finally:
            if sp.poll() is None:
                sp.kill()
                sp.wait()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.exists(), f"compiler not found: {compiler}"
    print(f"Testing std.web + zero-copy HTTP + std.tls client with: {compiler}")
    with tempfile.TemporaryDirectory(prefix="sweat_std_web_") as tmp:
        td = Path(tmp)
        test_section_1_in_process(compiler, td)
        test_section_2_live_tcp_and_client(compiler, td)
    print(f"\n=== SUMMARY (test_std_web): {PASS} passed, {FAIL} failed ===")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
