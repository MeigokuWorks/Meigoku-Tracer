"""
Helper utilities for BlackWidow
Common functions used across modules
"""

import asyncio
import socket
import ssl
from pathlib import Path
from typing import List, Optional, Dict, Any
import aiohttp
import requests
from urllib.parse import urljoin, urlparse


def setup_directories():
    """Create necessary directories for BlackWidow"""
    directories = [
        "reports",
        "wordlists",
        "logs"
    ]
    
    for directory in directories:
        Path(directory).mkdir(exist_ok=True)


async def resolve_domain(domain: str) -> Optional[str]:
    """Resolve domain to IP address"""
    try:
        ip = socket.gethostbyname(domain)
        return ip
    except socket.gaierror:
        return None


def is_valid_domain(domain: str) -> bool:
    """Check if domain is valid"""
    try:
        socket.gethostbyname(domain)
        return True
    except socket.gaierror:
        return False


async def make_request(url: str, method: str = "GET", headers: Optional[Dict] = None, 
                      timeout: int = 10, session: Optional[aiohttp.ClientSession] = None) -> Optional[Dict]:
    """Make HTTP request with error handling"""
    if headers is None:
        headers = {
            "User-Agent": "BlackWidow/1.0 (Bug Bounty Hunting Tool)"
        }
    
    try:
        if session:
            async with session.request(method, url, headers=headers, timeout=timeout) as response:
                return {
                    "status": response.status,
                    "headers": dict(response.headers),
                    "text": await response.text(),
                    "url": str(response.url)
                }
        else:
            async with aiohttp.ClientSession() as session:
                async with session.request(method, url, headers=headers, timeout=timeout) as response:
                    return {
                        "status": response.status,
                        "headers": dict(response.headers),
                        "text": await response.text(),
                        "url": str(response.url)
                    }
    except Exception as e:
        return None


def get_common_ports() -> List[int]:
    """Get list of common ports to scan"""
    return [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 993, 995, 1723, 3306,
        3389, 5900, 8080, 8443, 9000, 9090, 10000
    ]


def get_common_subdomains() -> List[str]:
    """Get list of common subdomains for brute forcing"""
    return [
        "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "webdisk",
        "ns2", "cpanel", "whm", "autodiscover", "autoconfig", "m", "imap", "test",
        "ns", "blog", "pop3", "dev", "www2", "admin", "forum", "news", "vpn", "ns3",
        "mail2", "remote", "dns", "ns4", "web", "api", "blog", "cdn", "secure",
        "vps", "mta", "webmail2", "ns5", "support", "static", "media", "help",
        "mobile", "wap", "proxy", "gateway", "shop", "store", "app", "apps",
        "cloud", "api2", "stage", "staging", "dev2", "test2", "demo", "beta",
        "internal", "intranet", "corp", "corporate", "office", "remote", "vpn2"
    ]


def get_common_directories() -> List[str]:
    """Get list of common directories to check"""
    return [
        "/", "/admin", "/administrator", "/backup", "/backups", "/bin", "/config",
        "/db", "/database", "/dev", "/files", "/ftp", "/home", "/images", "/img",
        "/includes", "/install", "/js", "/lib", "/libs", "/log", "/logs", "/media",
        "/new", "/news", "/old", "/php", "/plugins", "/private", "/public",
        "/resources", "/scripts", "/src", "/static", "/stats", "/temp", "/test",
        "/tmp", "/upload", "/uploads", "/user", "/users", "/util", "/utils",
        "/vendor", "/web", "/webadmin", "/webmail", "/wordpress", "/wp-admin",
        "/wp-content", "/wp-includes", "/.git", "/.svn", "/.env", "/.htaccess",
        "/robots.txt", "/sitemap.xml", "/crossdomain.xml", "/clientaccesspolicy.xml"
    ]


def get_xss_payloads() -> List[str]:
    """Get list of XSS payloads for testing"""
    return [
        "<script>alert('XSS')</script>",
        "<img src=x onerror=alert('XSS')>",
        "<svg onload=alert('XSS')>",
        "javascript:alert('XSS')",
        "data:text/html,<script>alert('XSS')</script>",
        "<iframe src=javascript:alert('XSS')></iframe>",
        "<body onload=alert('XSS')>",
        "<input autofocus onfocus=alert('XSS')>",
        "<select autofocus onfocus=alert('XSS')>",
        "<textarea autofocus onfocus=alert('XSS')>"
    ]


def get_sql_injection_payloads() -> List[str]:
    """Get list of SQL injection payloads for testing"""
    return [
        "' OR '1'='1",
        "' OR 1=1--",
        "'; DROP TABLE users--",
        "' UNION SELECT NULL--",
        "' UNION SELECT NULL,NULL--",
        "admin'--",
        "admin' #",
        "' OR 'x'='x",
        "1' OR '1' = '1'",
        "1' AND '1' = '2"
    ]


def clean_url(url: str) -> str:
    """Clean and normalize URL"""
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    
    # Remove trailing slash
    if url.endswith('/'):
        url = url[:-1]
    
    return url


def extract_domain(url: str) -> str:
    """Extract domain from URL"""
    parsed = urlparse(url)
    return parsed.netloc


def is_port_open(host: str, port: int, timeout: float = 1.0) -> bool:
    """Check if a port is open using socket"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        return result == 0
    except:
        return False


async def check_ssl_certificate(host: str, port: int = 443) -> Optional[Dict]:
    """Check SSL certificate information"""
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                return {
                    "subject": dict(x[0] for x in cert['subject']),
                    "issuer": dict(x[0] for x in cert['issuer']),
                    "version": cert['version'],
                    "serial_number": cert['serialNumber'],
                    "not_before": cert['notBefore'],
                    "not_after": cert['notAfter'],
                    "san": cert.get('subjectAltName', [])
                }
    except Exception:
        return None


def chunk_list(lst: List, chunk_size: int) -> List[List]:
    """Split list into chunks"""
    return [lst[i:i + chunk_size] for i in range(0, len(lst), chunk_size)]


def remove_duplicates(lst: List) -> List:
    """Remove duplicates while preserving order"""
    seen = set()
    return [x for x in lst if not (x in seen or seen.add(x))]


def safe_filename(filename: str) -> str:
    """Convert string to safe filename"""
    import re
    # Remove or replace invalid characters
    filename = re.sub(r'[<>:"/\\|?*]', '_', filename)
    # Remove leading/trailing spaces and dots
    filename = filename.strip('. ')
    return filename 