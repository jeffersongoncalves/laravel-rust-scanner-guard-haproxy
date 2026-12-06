![Laravel Rust Scanner Guard HAProxy](banners/laravel-rust-scanner-guard-haproxy.png)



# Laravel Rust Scanner Guard HAProxy

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-scanner-guard-haproxy?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-scanner-guard-haproxy/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-scanner-guard-haproxy/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-scanner-guard-haproxy/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-scanner-guard-haproxy?style=flat-square)](LICENSE.md)



HAProxy denylist sink for [laravel-rust-scanner-guard](https://github.com/jeffersongoncalves/laravel-rust-scanner-guard). Writes every banned IP and `ip_blocklist` entry in an HAProxy ACL file (one IP or CIDR per line), so banned scanners are rejected by HAProxy before they reach the app.



```text

# static

185.177.72.0/24

# scanner_path, expires 2026-11-20T10:00:00Z

203.0.113.7

```



Rust port of [jeffersongoncalves/laravel-scanner-guard-haproxy](https://github.com/jeffersongoncalves/laravel-scanner-guard-haproxy). Same file, same lines, same env vars.



> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.



## Installation



```toml

[dependencies]

laravel-rust-scanner-guard = { git = "https://github.com/jeffersongoncalves/laravel-rust-scanner-guard" }

laravel-rust-scanner-guard-haproxy = { git = "https://github.com/jeffersongoncalves/laravel-rust-scanner-guard-haproxy" }

```



```rust

Application::configure()

    .with_providers(|providers| {

        providers.add(laravel_rust_visitor_fingerprint::VisitorFingerprintServiceProvider);

        providers.add(laravel_rust_scanner_guard::ScannerGuardServiceProvider);

        providers.add(laravel_rust_scanner_guard_haproxy::ScannerGuardHaproxyServiceProvider);

    })

```



Load it with `src -f` in your frontend:



```haproxy

frontend web

    acl scanner_guard src -f /var/www/app/storage/app/scanner-guard/haproxy-denylist.lst

    http-request deny if scanner_guard

```



`scanner-guard:sync-denylist` now runs every minute, and right after every ban, unban and blocklist change.



## Configuration



| Env | Default | Meaning |

|---|---|---|

| `SCANNER_GUARD_HAPROXY_PATH` | `storage/app/scanner-guard/haproxy-denylist.lst` | Relative to the app's working directory |

| `SCANNER_GUARD_HAPROXY_RELOAD_COMMAND` | — | e.g. `sudo systemctl reload haproxy` |



The file is only rewritten when its content changes, through a temp file renamed over the target, so HAProxy never reads a half-written list. HAProxy only re-reads the file on reload: the command runs after a write, never otherwise. A non-zero exit is logged, never returned, and every sync runs it again until it succeeds (a `.reload` file next to the list marks it). The app's user must be allowed to run it without a password (sudoers).



### Behind a proxy or CDN



`src` is the connection's address. Behind Cloudflare or another proxy, match the forwarded address instead (`req.hdr_ip(CF-Connecting-IP)`), and only for requests from the proxy's ranges. Otherwise the denylist never matches a visitor.



## Testing



```bash

cargo test

```



## License



The MIT License (MIT). See [LICENSE](LICENSE.md).

