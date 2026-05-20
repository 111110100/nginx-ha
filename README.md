# Nginx tuner

## Usage
```bash
# Make executable
chmod +x nginx_gen.py

# Run with defaults (auto-detects resources, acts as reverse proxy)
./nginx_gen.py

# Run for a web server with WordPress & caching enabled
./nginx_gen.py --purpose web --enable-wordpress

# Use .env file for CI/CD pipelines
echo "PURPOSE=proxy" > .env
echo "ENABLE_WORDPRESS=true" >> .env
./nginx_gen.py

# WordPress Web Server with 3s microcache
./nginx_gen.py --purpose web --enable-wordpress --microcache-ttl 3

# Reverse Proxy Load Balancer (keeps proxy cache)
./nginx_gen.py --purpose proxy --enable-caching

# Custom PHP-FPM TCP backend
./nginx_gen.py --purpose web --php-socket 127.0.0.1:9000
```

## Verification Flow
```bash
# First request (cache miss)
curl -I http://yourdomain.com | grep X-FastCGI-Cache
# X-FastCGI-Cache: MISS

# Immediate second request (within TTL window)
curl -I http://yourdomain.com | grep X-FastCGI-Cache
# X-FastCGI-Cache: HIT

# Logged-in user or wp-admin (bypassed)
curl -I -b "wordpress_logged_in=abc" http://yourdomain.com | grep X-FastCGI-Cache
# X-FastCGI-Cache: BYPASS
```

## Output Structure
The script creates a clean directory tree ready for enterprise deployment:
```
nginx-conf/
├── core.conf                  # Worker & events block (replace /etc/nginx/nginx.conf http/events section)
├── snippets/
│   ├── performance.conf       # Timeouts, buffers, keepalive
│   ├── caching.conf           # Proxy cache paths & bypass rules
│   ├── ratelimit.conf         # IP-based zones & 429 status
│   ├── security.conf          # Hardening headers, method/bot filtering
│   └── wordpress.conf         # WP-specific locations, XML-RPC block, static caching
└── conf.d/
    ├── upstreams.conf         # Backend pool with keepalive
    └── default-site.conf      # Server block with includes
```

## Key SRE Design Choices
- **Zero Dependencies:** Uses only Python standard library (os, subprocess, tempfile, argparse).
- **Dynamic Sizing:** Buffers, connections, and cache zones scale mathematically with available RAM, capped at safe enterprise limits to prevent OOM.
- **HSTS & CSP Hardening:** Pre-configured `Strict-Transport-Security` and restrictive `Content-Security-Policy` for out-of-the-box A+ security ratings.
- **Static File Caching:** Implements `open_file_cache` to minimize syscall overhead for high-performance asset delivery.
- **Proxy/FastCGI Buffer Scaling:** Fine-tuned buffering and `busy_buffers_size` (2x scaling) to prevent disk-I/O bottlenecking during high concurrency.
- **Safe Validation:** Spins up a temporary Nginx instance with isolated include paths to run `nginx -t` without touching your production config.
- **Sysctl Intelligence:** Recommends kernel-level TCP/file descriptor tuning aligned with `worker_rlimit_nofile` and role-specific network behavior.
- **Defense-in-Depth:** Rate limiting zones, header stripping, method whitelisting, and cache-bypass logic for WP admin/API endpoints are pre-wired but easily tunable.

Deploy, monitor `X-Cache-Status` and `upstream_response_time`, and adjust zones based on your specific traffic patterns.

## Changelog
### v2.1.0 (2026-05-20)
- **Security:** Added HSTS and hardened CSP headers in `security.conf`.
- **Performance:** Implemented `open_file_cache` for optimized static asset delivery.
- **Optimization:** Added FastCGI buffer scaling and optimized `proxy_busy_buffers_size` logic.
- **Reliability:** Added essential proxy headers (`Host`, `X-Forwarded-For`, etc.) to the proxy template.
- **Fix:** Resolved `KeyError` during config generation by escaping literal braces in Nginx templates.
