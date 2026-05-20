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
- **Safe Validation:** Spins up a temporary Nginx instance with isolated include paths to run nginx -t without touching your production config.
- **Sysctl Intelligence:** Recommends kernel-level TCP/file descriptor tuning aligned with worker_rlimit_nofile and role-specific network behavior.
- **Defense-in-Depth:** Rate limiting zones, header stripping, method whitelisting, and cache-bypass logic for WP admin/API endpoints are pre-wired but easily tunable.

Deploy, monitor X-Cache-Status and upstream_response_time, and adjust zones based on your specific traffic patterns.
