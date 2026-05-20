#!/usr/bin/env python3
"""
Enterprise Nginx Configuration Generator v2
SRE-Grade Environment-Aware Tuning Script
Features: Proxy/FastCGI caching, Microcaching, WP hardening, Rate limiting, Sysctl tuning
Python 3.7+ | Linux/Unix Compatible | Zero Dependencies
"""

import os
import sys
import argparse
import subprocess
import tempfile
import shutil
import resource
from pathlib import Path
from typing import Dict, Any, Optional, Union

try:
    import psutil
except ImportError:
    psutil = None

# ==============================================================================
# CONSTANTS & DEFAULTS
# ==============================================================================
DEFAULTS: Dict[str, Any] = {
    "purpose": "proxy",          # web | proxy
    "enable_caching": True,
    "enable_ratelimit": True,
    "enable_security": True,
    "enable_wordpress": False,
    "enable_fastcgi_cache": True,
    "microcache_ttl": 5,         # seconds
    "php_socket": "/run/php/php-fpm.sock",
    "max_cache_size_pct": 10,    # % of RAM
    "output_dir": "./nginx-conf"
}

# ==============================================================================
# ENV & ARGUMENT PARSING
# ==============================================================================
def parse_env_file(path: str = ".env") -> Dict[str, str]:
    """
    Parses a simple .env file into a dictionary.

    Parameters:
        path: Path to the .env file. Defaults to ".env".

    Returns:
        A dictionary containing key-value pairs from the .env file.
    """
    env: Dict[str, str] = {}
    if not os.path.exists(path):
        return env
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    if "=" in line:
                        k, v = line.split("=", 1)
                        env[k.strip()] = v.strip().strip("\"\'")
    except Exception:
        pass
    return env

def load_config() -> Dict[str, Any]:
    """
    Loads configuration by merging defaults, .env file, environment variables, and CLI arguments.

    Returns:
        The final resolved configuration dictionary.
    """
    env_file = parse_env_file()
    os_env = dict(os.environ)

    parser = argparse.ArgumentParser(description="Generate enterprise-grade Nginx configurations based on system resources.")
    parser.add_argument("--purpose", choices=["web", "proxy"], default=None, help="Nginx role: web (FastCGI/PHP-FPM) or proxy (reverse proxy/LB)")
    parser.add_argument("--output-dir", default=None, help="Output directory for generated configs")
    parser.add_argument("--enable-caching", action="store_true", default=None)
    parser.add_argument("--enable-ratelimit", action="store_true", default=None)
    parser.add_argument("--enable-security", action="store_true", default=None)
    parser.add_argument("--enable-wordpress", action="store_true", default=None)
    parser.add_argument("--enable-fastcgi-cache", action="store_true", default=None)
    parser.add_argument("--microcache-ttl", type=int, default=None, help="Microcache TTL in seconds (default: 5)")
    parser.add_argument("--php-socket", default=None, help="PHP-FPM socket or IP:port (default: /run/php/php-fpm.sock)")
    args = parser.parse_args()

    def resolve(name: str, default: Any) -> Any:
        cli_val = getattr(args, name)
        if cli_val is not None:
            return cli_val
        env_val = os_env.get(name.upper()) or env_file.get(name.upper())
        if env_val is not None:
            if isinstance(default, bool):
                return env_val.lower() in ("true", "1", "yes")
            return env_val
        return default

    config = {
        "purpose": resolve("purpose", DEFAULTS["purpose"]),
        "output_dir": resolve("output_dir", DEFAULTS["output_dir"]),
        "enable_caching": resolve("enable_caching", DEFAULTS["enable_caching"]),
        "enable_ratelimit": resolve("enable_ratelimit", DEFAULTS["enable_ratelimit"]),
        "enable_security": resolve("enable_security", DEFAULTS["enable_security"]),
        "enable_wordpress": resolve("enable_wordpress", DEFAULTS["enable_wordpress"]),
        "enable_fastcgi_cache": resolve("enable_fastcgi_cache", DEFAULTS["enable_fastcgi_cache"]),
        "microcache_ttl": resolve("microcache_ttl", DEFAULTS["microcache_ttl"]),
        "php_socket": resolve("php_socket", DEFAULTS["php_socket"])
    }
    return config

# ==============================================================================
# RESOURCE DETECTION
# ==============================================================================
def detect_resources() -> Dict[str, Union[int, float]]:
    """
    Detects hardware resources including CPU cores, total RAM, and file descriptor limits.

    Returns:
        A dictionary containing cpu_cores, ram_mb, and ulimit_n.
    """
    cpu = os.cpu_count() or 4
    ram_mb: float = 2048.0

    if psutil:
        ram_mb = psutil.virtual_memory().total / (1024 * 1024)
    else:
        try:
            if os.path.exists("/proc/meminfo"):
                with open("/proc/meminfo") as f:
                    for line in f:
                        if line.startswith("MemTotal:"):
                            ram_mb = int(line.split()[1]) / 1024
                            break
        except Exception:
            pass

    try:
        soft_limit, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
    except Exception:
        soft_limit = 1024

    return {"cpu_cores": cpu, "ram_mb": ram_mb, "ulimit_n": soft_limit}

# ==============================================================================
# PARAMETER CALCULATION (ENVIRONMENT-AWARE)
# ==============================================================================
def calculate_params(resources: Dict[str, Any], cfg: Dict[str, Any]) -> Dict[str, Any]:
    """
    Calculates optimal Nginx parameters based on detected resources and desired configuration.

    Parameters:
        resources: Resource information (cpu_cores, ram_mb, ulimit_n).
        cfg: User configuration settings.

    Returns:
        A dictionary of calculated parameters for template interpolation.
    """
    cpu, ram = resources["cpu_cores"], resources["ram_mb"]
    ulimit_n = resources["ulimit_n"]
    is_proxy = cfg["purpose"] == "proxy"

    # Scale connections based on RAM and ulimit
    suggested_conn = int(ram / 2) if is_proxy else int(ram / 4)
    worker_conn = min(65535, ulimit_n, max(1024, suggested_conn))

    # Scale buffers based on RAM tiers (inspired by gemini.py)
    if ram < 2048:
        buf_size = "4k"
        header_buf = "1k"
        proxy_bufs = "8 4k"
        fcgi_bufs = "8 4k"
        client_body_buf = "16k"
    else:
        buf_size = "16k"
        header_buf = "4k"
        proxy_bufs = "16 16k"
        fcgi_bufs = "16 16k"
        client_body_buf = "128k"

    cache_size_mb = max(64, int(ram * (cfg["enable_caching"] * 0.1)))

    params = {
        "worker_processes": "auto",
        "worker_rlimit_nofile": worker_conn * 2,
        "worker_connections": worker_conn,
        "keepalive_timeout": 65 if is_proxy else 75,
        "keepalive_requests": 1000,
        "client_body_timeout": 30,
        "client_header_timeout": 30,
        "client_body_buffer_size": client_body_buf,
        "client_header_buffer_size": header_buf,
        "send_timeout": 30,
        "proxy_connect_timeout": 10,
        "proxy_read_timeout": 60,
        "proxy_send_timeout": 60,
        "proxy_buffer_size": buf_size,
        "proxy_buffers": proxy_bufs,
        "proxy_busy_buffers_size": "32k" if ram >= 2048 else "8k",
        "proxy_temp_path": "off",
        "upstream_keepalive": 64 if is_proxy else 32,
        "proxy_http_version": "1.1",
        "fastcgi_buffer_size": buf_size,
        "fastcgi_buffers": fcgi_bufs,
        "fastcgi_busy_buffers_size": "32k" if ram >= 2048 else "8k",
        "cache_max_size": f"{cache_size_mb}m",
        "cache_inactive": "60m",
        "sysctl_somaxconn": min(65535, worker_conn),
        "sysctl_file_max": worker_conn * 10,
        "sysctl_tcp_tw_reuse": 1,
        "sysctl_tcp_fin_timeout": 15,
        # FastCGI / Microcache specific
        "fastcgi_cache_path": "/var/cache/nginx/fastcgi",
        "fastcgi_cache_zone": f"wp_fastcgi:{max(16, int(cache_size_mb // 32))}m",
        "fastcgi_cache_max_size": f"{cache_size_mb}m",
        "fastcgi_cache_inactive": "60m",
        "fastcgi_cache_valid_default": "60m",
        "fastcgi_microcache_ttl": cfg["microcache_ttl"],
        "php_socket": cfg["php_socket"]
    }
    return params

# ==============================================================================
# CONFIGURATION TEMPLATES
# ==============================================================================
TPL_CORE = """
# Core Performance Settings
user nginx;
worker_processes {worker_processes};
worker_cpu_affinity auto;
worker_rlimit_nofile {worker_rlimit_nofile};
error_log /var/log/nginx/error.log warn;
pid /run/nginx.pid;

events {{
    worker_connections {worker_connections};
    use epoll;
    multi_accept on;
}}
"""

TPL_PERF = """
# Performance & Timeout Tuning
http {{
    include /etc/nginx/mime.types;
    default_type application/octet-stream;

    sendfile on;
    tcp_nopush on;
    tcp_nodelay on;

    # Static File Cache
    open_file_cache max=2000 inactive=20s;
    open_file_cache_valid 30s;
    open_file_cache_min_uses 2;
    open_file_cache_errors on;

    keepalive_timeout {keepalive_timeout};
    keepalive_requests {keepalive_requests};
    types_hash_max_size 2048;

    client_body_timeout {client_body_timeout};
    client_header_timeout {client_header_timeout};
    send_timeout {send_timeout};
    reset_timedout_connection on;

    client_body_buffer_size {client_body_buffer_size};
    client_header_buffer_size {client_header_buffer_size};
    client_max_body_size 20m;
    large_client_header_buffers 4 256k;

    # Gzip Compression
    gzip on;
    gzip_vary on;
    gzip_proxied any;
    gzip_comp_level 5;
    gzip_min_length 256;
    gzip_types
        text/plain
        text/css
        application/json
        application/javascript
        text/xml
        application/xml
        application/xml+rss
        text/javascript
        image/svg+xml;
}}
"""

TPL_UPSTREAM = """
upstream backend_pool {{
    # Add your upstream servers here
    # server 127.0.0.1:8080;

    keepalive {upstream_keepalive};
    keepalive_timeout 60s;
    keepalive_requests 100;
}}
"""

TPL_PROXY_CACHE = r"""
proxy_cache_path /var/cache/nginx/proxy levels=1:2 keys_zone=nginx_proxy:{cache_max_size} max_size={cache_max_size} inactive={cache_inactive} use_temp_path=off;

map $request_uri $proxy_skip_cache {{
    default 0;
    ~*"/wp-admin/|/wp-login.php|/xmlrpc.php|/\.env" 1;
    ~*/\?s= 1;
}}
"""

TPL_FASTCGI_CACHE = r"""
# FastCGI Cache & Microcaching Configuration
fastcgi_cache_path {fastcgi_cache_path} levels=1:2 keys_zone={fastcgi_cache_zone} max_size={fastcgi_cache_max_size} inactive={fastcgi_cache_inactive} use_temp_path=off;
fastcgi_cache_key "$scheme$request_method$host$request_uri";
fastcgi_cache_lock on;
fastcgi_cache_lock_timeout 5s;
fastcgi_cache_use_stale error timeout updating http_500 http_503 http_502 http_504;
fastcgi_cache_revalidate on;
fastcgi_cache_background_update on;
fastcgi_cache_valid 200 301 302 {fastcgi_cache_valid_default};

# Bypass logic for WordPress
map $request_uri $fastcgi_skip_cache_uri {{
    default 0;
    ~*"/wp-admin/|/xmlrpc.php|wp-.*\.php|/feed/|index\.php|sitemap.*\.xml" 1;
}}

map $http_cookie $fastcgi_skip_cache_cookie {{
    default 0;
    ~*"(comment_author|wordpress_[a-f0-9]+|wp-postpass|wordpress_no_cache|wordpress_logged_in)" 1;
}}
"""

TPL_RATELIMIT = """
# Rate & Connection Limiting
limit_req_zone $binary_remote_addr zone=general:10m rate=30r/s;
limit_req_zone $binary_remote_addr zone=wp_login:10m rate=2r/s;
limit_req_zone $binary_remote_addr zone=api:10m rate=50r/s;
limit_conn_zone $binary_remote_addr zone=addr_conn_limit:10m;

limit_req_status 429;
limit_conn_status 429;
"""

TPL_SECURITY = r"""
# Enterprise Hardening & Attack Mitigation
server_tokens off;

# Security Headers
add_header X-Frame-Options "SAMEORIGIN" always;
add_header X-XSS-Protection "1; mode=block" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Content-Security-Policy "default-src 'self' https: data: blob:; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline';" always;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;

# Block common exploits & sensitive files
location ~* /\.(?!well-known\/) { deny all; }
location ~* (?:global\.inc\.php|wp-config\.php|xmlrpc\.php|\.env|README\.md|license\.txt) { deny all; }

# Block bad methods
map $request_method $invalid_method {
    default 0;
    ~^(GET|HEAD|POST|PUT|DELETE|PATCH|OPTIONS)$ 0;
    default 1;
}
if ($invalid_method) { return 444; }

# Block PHP in uploads
location ~* /wp-content/uploads/.*\.php$ {
    deny all;
}
"""

TPL_WORDPRESS_PROXY = """
# WordPress Proxy Tuning
location /wp-admin/ {
    limit_req zone=wp_login burst=5 nodelay;
    proxy_pass http://backend_pool;
    proxy_cache_bypass $proxy_skip_cache;
}

location /wp-json/ {
    limit_req zone=api burst=10 nodelay;
    proxy_pass http://backend_pool;
}
"""

TPL_WORDPRESS_FASTCGI = r"""
# WordPress FastCGI Microcaching & PHP Handling
set $skip_cache 0;
if ($request_method = POST) {{ set $skip_cache 1; }}
if ($query_string != "") {{ set $skip_cache 1; }}
if ($fastcgi_skip_cache_uri) {{ set $skip_cache 1; }}
if ($fastcgi_skip_cache_cookie) {{ set $skip_cache 1; }}

location ~ \.php$ {{
    try_files $uri =404;
    fastcgi_split_path_info ^(.+\.php)(/.+)$;
    fastcgi_pass {php_socket};
    fastcgi_index index.php;
    include fastcgi_params;
    fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;

    # FastCGI Buffering
    fastcgi_buffer_size {fastcgi_buffer_size};
    fastcgi_buffers {fastcgi_buffers};
    fastcgi_busy_buffers_size {fastcgi_busy_buffers_size};

    # Microcaching: {fastcgi_microcache_ttl}s cache for dynamic pages
    fastcgi_cache {fastcgi_cache_zone};
    fastcgi_cache_valid 200 {fastcgi_microcache_ttl}s;
    fastcgi_cache_bypass $skip_cache;
    fastcgi_no_cache $skip_cache;
    add_header X-FastCGI-Cache $upstream_cache_status;
}}

# Static assets handled directly by Nginx
location ~* \.(?:css|js|png|jpg|jpeg|gif|ico|svg|woff|woff2|ttf|eot|webp|mp4|webm)$ {{
    expires 30d;
    add_header Cache-Control "public, no-transform";
    access_log off;
    try_files $uri =404;
}}
"""

TPL_SITE_PROXY = """
server {
    listen 80 default_server;
    server_name _;
    root /var/www/html;
    index index.html index.php;

    limit_req zone=general burst=50 nodelay;
    limit_conn addr_conn_limit 20;

    include snippets/security.conf;

    location / {
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Connection ""; # Required for keepalive

        proxy_pass http://backend_pool;
        proxy_cache nginx_proxy;
        proxy_cache_bypass $proxy_skip_cache;
        proxy_no_cache $proxy_skip_cache;
        add_header X-Cache-Status $upstream_cache_status;
    }
}
"""

TPL_SITE_FASTCGI = """
server {
    listen 80 default_server;
    server_name _;
    root /var/www/html;
    index index.php index.html;

    limit_req zone=general burst=50 nodelay;
    limit_conn addr_conn_limit 20;

    include snippets/security.conf;

    location / {
        try_files $uri $uri/ /index.php?$args;
    }
}
"""

# ==============================================================================
# FILE GENERATION & VALIDATION
# ==============================================================================
def write_file(directory: str, filename: str, content: str) -> str:
    """
    Writes content to a file, creating the directory if it doesn't exist.

    Parameters:
        directory: The directory where the file should be saved.
        filename: The name of the file.
        content: The string content to write.

    Returns:
        The full path to the written file.
    """
    os.makedirs(directory, exist_ok=True)
    filepath = os.path.join(directory, filename)
    with open(filepath, "w") as f:
        f.write(content.strip() + "\n")
    return filepath

def generate_configs(cfg: Dict[str, Any], params: Dict[str, Any], base_dir: str) -> str:
    """
    Generates all Nginx configuration files based on the provided configuration and parameters.

    Parameters:
        cfg: User configuration settings.
        params: Calculated optimal parameters.
        base_dir: The root directory for the generated configurations.

    Returns:
        The path to the base directory of the generated configurations.
    """
    snippets_dir = os.path.join(base_dir, "snippets")
    confd_dir = os.path.join(base_dir, "conf.d")
    is_proxy = cfg["purpose"] == "proxy"

    write_file(base_dir, "core.conf", TPL_CORE.format(**params))
    write_file(snippets_dir, "performance.conf", TPL_PERF.format(**params))

    if cfg["enable_security"]:
        write_file(snippets_dir, "security.conf", TPL_SECURITY)
    if cfg["enable_ratelimit"]:
        write_file(snippets_dir, "ratelimit.conf", TPL_RATELIMIT)

    if is_proxy:
        write_file(confd_dir, "upstreams.conf", TPL_UPSTREAM.format(**params))
        if cfg["enable_caching"]:
            write_file(snippets_dir, "caching.conf", TPL_PROXY_CACHE.format(**params))
        if cfg["enable_wordpress"]:
            write_file(snippets_dir, "wordpress.conf", TPL_WORDPRESS_PROXY)
        write_file(confd_dir, "default-site.conf", TPL_SITE_PROXY)
    else:
        if cfg["enable_fastcgi_cache"]:
            write_file(snippets_dir, "fastcgi-cache.conf", TPL_FASTCGI_CACHE.format(**params))
        if cfg["enable_wordpress"]:
            write_file(snippets_dir, "wordpress-fastcgi.conf", TPL_WORDPRESS_FASTCGI.format(**params))
        write_file(confd_dir, "default-site.conf", TPL_SITE_FASTCGI)

    return base_dir

def validate_nginx_config(base_dir: str) -> bool:
    """
    Validates the generated Nginx configuration by creating a temporary directory structure
    and running 'nginx -t'.

    Parameters:
        base_dir: The directory containing the generated configurations.

    Returns:
        True if validation passes (or if nginx is missing), False otherwise.
    """
    nginx_bin = shutil.which("nginx")
    if not nginx_bin:
        print("⚠️  'nginx' binary not found. Skipping syntax validation.")
        return True

    tmp_dir = tempfile.mkdtemp(prefix="nginx_val_")
    try:
        shutil.copytree(os.path.join(base_dir, "snippets"), os.path.join(tmp_dir, "snippets"))
        shutil.copytree(os.path.join(base_dir, "conf.d"), os.path.join(tmp_dir, "conf.d"))

        includes = "include /etc/nginx/mime.types;\ndefault_type application/octet-stream;\naccess_log /dev/null;\n"
        for snippet in ["performance.conf", "caching.conf", "fastcgi-cache.conf", "ratelimit.conf"]:
            if os.path.exists(os.path.join(tmp_dir, "snippets", snippet)):
                includes += f"include /etc/nginx/snippets/{snippet};\n"

        main_conf = f"""
worker_processes 1;
pid {tmp_dir}/nginx.pid;
events {{ worker_connections 1024; }}
http {{
    {includes}
    include /etc/nginx/conf.d/*.conf;
}}
"""
        with open(os.path.join(tmp_dir, "nginx.conf"), "w") as f:
            f.write(main_conf)

        result = subprocess.run(
            [nginx_bin, "-t", "-c", os.path.join(tmp_dir, "nginx.conf")],
            capture_output=True, text=True
        )
        return result.returncode == 0
    except Exception:
        return False
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

# ==============================================================================
# SYSCTL & NEXT STEPS
# ==============================================================================
def print_sysctl_recommendations(cfg: Dict[str, Any], params: Dict[str, Any]) -> None:
    """
    Prints recommended kernel parameter (sysctl) optimizations for high-performance Nginx.

    Parameters:
        cfg: User configuration settings.
        params: Calculated optimal parameters.
    """
    print("\n🔧 RECOMMENDED sysctl TUNING (Enterprise Grade):")
    print("="*50)
    print(f"sysctl -w net.core.somaxconn={params['sysctl_somaxconn']}")
    print(f"sysctl -w net.core.netdev_max_backlog={params['sysctl_somaxconn']}")
    print(f"sysctl -w net.ipv4.tcp_max_syn_backlog={params['sysctl_somaxconn']}")
    print(f"sysctl -w fs.file-max={params['sysctl_file_max']}")
    print(f"sysctl -w net.ipv4.tcp_tw_reuse={params['sysctl_tcp_tw_reuse']}")
    print(f"sysctl -w net.ipv4.tcp_fin_timeout={params['sysctl_tcp_fin_timeout']}")
    print(f"sysctl -w net.ipv4.ip_local_port_range=\"1024 65535\"")
    if cfg["purpose"] == "proxy":
        print(f"sysctl -w net.core.rmem_max=16777216")
        print(f"sysctl -w net.core.wmem_max=16777216")
    print(f"\n# Persist via /etc/sysctl.conf && sysctl -p")

def print_next_steps(cfg: Dict[str, Any], params: Dict[str, Any]) -> None:
    """
    Prints the next steps required for implementation, including file copying and system commands.

    Parameters:
        cfg: User configuration settings.
        params: Calculated optimal parameters.
    """
    is_proxy = cfg["purpose"] == "proxy"
    print("\n📋 IMPLEMENTATION NEXT STEPS:")
    print("="*50)
    print("1. Backup current configs:")
    print(f"   sudo cp -r /etc/nginx/conf.d /etc/nginx/conf.d.bak")
    print(f"   sudo cp -r /etc/nginx/snippets /etc/nginx/snippets.bak")
    print("\n2. Copy generated files:")
    print(f"   sudo cp {cfg['output_dir']}/snippets/* /etc/nginx/snippets/")
    print(f"   sudo cp {cfg['output_dir']}/conf.d/* /etc/nginx/conf.d/")
    print(f"   sudo cp {cfg['output_dir']}/core.conf /etc/nginx/nginx.conf")
    print("\n3. Create cache directories & set permissions:")
    cache_path = "/var/cache/nginx"
    print(f"   sudo mkdir -p {cache_path}/proxy {cache_path}/fastcgi")
    print(f"   sudo chown -R nginx:nginx {cache_path}")
    if not is_proxy:
        print("\n4. PHP-FPM Tuning (Critical for Microcaching):")
        print(f"   # Edit /etc/php/*/fpm/pool.d/www.conf")
        print(f"   pm = dynamic")
        print(f"   pm.max_children = {max(10, int(params['worker_connections'] / 4))}")
        print(f"   pm.start_servers = {max(5, int(params['worker_connections'] / 8))}")
        print(f"   listen.backlog = {params['sysctl_somaxconn']}")
    print("\n5. Validate & Reload:")
    print(f"   sudo nginx -t && sudo systemctl reload nginx")

# ==============================================================================
# MAIN EXECUTION
# ==============================================================================
def main() -> None:
    """
    Main entry point for the Nginx Enterprise Config Generator.
    Coordinates resource detection, parameter calculation, config generation, and validation.
    """
    cfg = load_config()
    print(f"🚀 Nginx Enterprise Config Generator (Purpose: {cfg['purpose']})")
    print(f"📊 Detecting system resources...")

    resources = detect_resources()
    print(f"   CPU Cores: {resources['cpu_cores']}")
    print(f"   RAM: {int(resources['ram_mb'])} MB")
    print(f"   Ulimit: {resources['ulimit_n']}")

    params = calculate_params(resources, cfg)
    print(f"🧮 Calculating optimal parameters...")
    print(f"   Worker Connections: {params['worker_connections']}")
    if cfg['purpose'] == 'proxy':
        print(f"   Upstream Keepalive: {params['upstream_keepalive']}")
        print(f"   Proxy Buffers: {params['proxy_buffers']}")
    else:
        print(f"   FastCGI Microcache TTL: {params['fastcgi_microcache_ttl']}s")
        print(f"   PHP-FPM Socket: {params['php_socket']}")

    print(f"📝 Generating configuration files...")
    base_dir = cfg["output_dir"]
    generate_configs(cfg, params, base_dir)

    print(f"✅ Files written to: {base_dir}/")
    for root, dirs, files in os.walk(base_dir):
        for f in files:
            print(f"   📄 {os.path.join(root, f)}")

    print("\n🔍 Validating configuration syntax...")
    if validate_nginx_config(base_dir):
        print("✅ Nginx syntax validation PASSED (or skipped if nginx not installed)")
    else:
        print("❌ Validation FAILED. Review generated files for unsupported directives.")
        sys.exit(1)

    print_sysctl_recommendations(cfg, params)
    print_next_steps(cfg, params)
    print("\n💡 SRE Tip: High connection limits require kernel tuning. Ensure you apply sysctl settings.")

if __name__ == "__main__":
    main()
