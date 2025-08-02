"""
Open Redirect Scanner Plugin for BlackWidow
Detects Open Redirect vulnerabilities
"""

import aiohttp
from typing import Dict, Any, List
from urllib.parse import urljoin, urlparse

# Plugin metadata
PLUGIN_NAME = "Open Redirect Scanner"
PLUGIN_DESCRIPTION = "Detects Open Redirect vulnerabilities"
PLUGIN_VERSION = "1.0"
PLUGIN_AUTHOR = "BlackWidow"

# Open redirect payloads to test
REDIRECT_PAYLOADS = [
    "https://evil.com",
    "https://attacker.com",
    "https://malicious.com",
    "https://phishing.com",
    "https://steal.com",
    "https://hack.com",
    "https://evil.example.com",
    "https://attacker.example.com",
    "//evil.com",
    "//attacker.com",
    "javascript:alert('redirect')",
    "data:text/html,<script>alert('redirect')</script>",
    "file:///etc/passwd",
    "ftp://evil.com",
    "http://evil.com",
    "https://google.com",
    "https://bing.com",
    "https://yahoo.com"
]

async def run(context: Dict[str, Any]) -> Dict[str, Any]:
    """
    Main plugin function
    
    Args:
        context: Dictionary containing scan context
            - domain: Target domain
            - subdomains: List of discovered subdomains
            - session: aiohttp session for requests
            - results: Current scan results
    
    Returns:
        Dict containing plugin results
    """
    domain = context.get("domain", "")
    subdomains = context.get("subdomains", [])
    session = context.get("session")
    results = context.get("results", {})
    
    plugin_results = {
        "plugin_name": PLUGIN_NAME,
        "findings": [],
        "status": "completed",
        "tested_urls": [],
        "vulnerable_endpoints": []
    }
    
    if not session:
        plugin_results["status"] = "error"
        plugin_results["error"] = "No session provided"
        return plugin_results
    
    # Common redirect parameters to test
    redirect_params = [
        "redirect", "redirect_uri", "redirect_url", "return", "returnTo",
        "goto", "next", "target", "url", "link", "href", "dest",
        "destination", "redir", "r", "u", "continue", "next_page",
        "return_url", "returnTo", "return_to", "returnUrl", "returnURL",
        "callback", "cb", "success_url", "successUrl", "successURL",
        "failure_url", "failureUrl", "failureURL", "cancel_url",
        "cancelUrl", "cancelURL", "logout_url", "logoutUrl", "logoutURL"
    ]
    
    # Test main domain and subdomains
    targets = [domain] + subdomains
    
    for target in targets:
        if not target:
            continue
        
        # Test common redirect endpoints
        redirect_endpoints = [
            f"https://{target}/login",
            f"https://{target}/logout",
            f"https://{target}/auth",
            f"https://{target}/signin",
            f"https://{target}/signout",
            f"https://{target}/register",
            f"https://{target}/profile",
            f"https://{target}/account",
            f"https://{target}/settings",
            f"https://{target}/admin",
            f"https://{target}/dashboard",
            f"https://{target}/home",
            f"https://{target}/index",
            f"https://{target}/",
            f"https://{target}/api/auth",
            f"https://{target}/api/login",
            f"https://{target}/api/logout",
            f"https://{target}/oauth",
            f"https://{target}/oauth/callback",
            f"https://{target}/sso",
            f"https://{target}/saml",
            f"https://{target}/openid"
        ]
        
        for endpoint in redirect_endpoints:
            for param in redirect_params:
                for payload in REDIRECT_PAYLOADS:
                    test_url = f"{endpoint}?{param}={payload}"
                    plugin_results["tested_urls"].append(test_url)
                    
                    try:
                        async with session.get(test_url, timeout=10, allow_redirects=False) as response:
                            # Check for redirect response
                            if await check_redirect_response(response, payload):
                                finding = {
                                    "url": test_url,
                                    "parameter": param,
                                    "payload": payload,
                                    "status_code": response.status,
                                    "location_header": response.headers.get("Location", ""),
                                    "severity": "high",
                                    "description": f"Potential Open Redirect in parameter '{param}'"
                                }
                                plugin_results["findings"].append(finding)
                                plugin_results["vulnerable_endpoints"].append(endpoint)
                    
                    except Exception as e:
                        # Some errors might indicate redirect (timeout, etc.)
                        if "timeout" in str(e).lower():
                            finding = {
                                "url": test_url,
                                "parameter": param,
                                "payload": payload,
                                "error": str(e),
                                "severity": "medium",
                                "description": f"Potential Open Redirect (timeout) in parameter '{param}'"
                            }
                            plugin_results["findings"].append(finding)
    
    plugin_results["total_tested"] = len(plugin_results["tested_urls"])
    plugin_results["total_findings"] = len(plugin_results["findings"])
    
    return plugin_results

async def check_redirect_response(response: aiohttp.ClientResponse, payload: str) -> bool:
    """Check if response indicates Open Redirect vulnerability"""
    try:
        # Check for redirect status codes
        if response.status in [301, 302, 303, 307, 308]:
            location_header = response.headers.get("Location", "")
            
            # Check if Location header contains the payload
            if payload in location_header:
                return True
            
            # Check if Location header points to external domain
            if location_header.startswith(("http://", "https://")):
                try:
                    parsed_location = urlparse(location_header)
                    parsed_payload = urlparse(payload)
                    
                    # Check if redirect goes to external domain
                    if parsed_location.netloc and parsed_location.netloc != parsed_payload.netloc:
                        return True
                except:
                    pass
        
        # Check for JavaScript redirects in response body
        elif response.status == 200:
            content = await response.text()
            
            # Look for JavaScript redirects
            js_redirects = [
                f"window.location='{payload}'",
                f"window.location=\"{payload}\"",
                f"location.href='{payload}'",
                f"location.href=\"{payload}\"",
                f"location='{payload}'",
                f"location=\"{payload}\"",
                f"document.location='{payload}'",
                f"document.location=\"{payload}\"",
                f"window.open('{payload}')",
                f"window.open(\"{payload}\")"
            ]
            
            for js_redirect in js_redirects:
                if js_redirect in content:
                    return True
            
            # Look for meta refresh redirects
            if f"<meta http-equiv=\"refresh\" content=\"0;url={payload}\"" in content:
                return True
        
        # Check for other redirect indicators
        elif response.status in [400, 403, 500]:
            content = await response.text()
            
            # Sometimes error pages contain redirect logic
            if payload in content and any(indicator in content.lower() for indicator in ["redirect", "location", "href"]):
                return True
    
    except Exception:
        pass
    
    return False 