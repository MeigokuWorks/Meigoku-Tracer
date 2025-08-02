"""
SSRF Scanner Plugin for BlackWidow
Detects Server-Side Request Forgery vulnerabilities
"""

import aiohttp
from typing import Dict, Any, List
from urllib.parse import urljoin, urlparse

# Plugin metadata
PLUGIN_NAME = "SSRF Scanner"
PLUGIN_DESCRIPTION = "Detects Server-Side Request Forgery vulnerabilities"
PLUGIN_VERSION = "1.0"
PLUGIN_AUTHOR = "BlackWidow"

# SSRF payloads to test
SSRF_PAYLOADS = [
    "http://127.0.0.1",
    "http://localhost",
    "http://0.0.0.0",
    "http://[::1]",
    "http://169.254.169.254",  # AWS metadata
    "http://169.254.170.2",    # AWS metadata
    "http://metadata.google.internal",  # GCP metadata
    "http://169.254.169.254/latest/meta-data/",  # AWS metadata
    "http://100.100.100.200/latest/meta-data/",  # Alibaba Cloud
    "http://169.254.169.254/latest/user-data/",  # AWS user data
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
    
    # Common SSRF parameters to test
    ssrf_params = [
        "url", "uri", "path", "src", "dest", "redirect", "redirect_uri",
        "callback", "return", "next", "link", "image", "file", "page",
        "feed", "host", "port", "proxy", "data", "reference", "site",
        "url", "target", "domain", "hostname", "ip", "server", "api"
    ]
    
    # Test main domain and subdomains
    targets = [domain] + subdomains
    
    for target in targets:
        if not target:
            continue
        
        # Test common SSRF endpoints
        ssrf_endpoints = [
            f"https://{target}/api/",
            f"https://{target}/admin/",
            f"https://{target}/upload/",
            f"https://{target}/proxy/",
            f"https://{target}/fetch/",
            f"https://{target}/import/",
            f"https://{target}/load/",
            f"https://{target}/include/",
            f"https://{target}/require/",
            f"https://{target}/file/",
            f"https://{target}/image/",
            f"https://{target}/avatar/",
            f"https://{target}/profile/",
            f"https://{target}/user/",
            f"https://{target}/account/"
        ]
        
        for endpoint in ssrf_endpoints:
            for param in ssrf_params:
                for payload in SSRF_PAYLOADS:
                    test_url = f"{endpoint}?{param}={payload}"
                    plugin_results["tested_urls"].append(test_url)
                    
                    try:
                        async with session.get(test_url, timeout=5) as response:
                            # Check for SSRF indicators
                            if await check_ssrf_response(response, payload):
                                finding = {
                                    "url": test_url,
                                    "parameter": param,
                                    "payload": payload,
                                    "status_code": response.status,
                                    "severity": "high",
                                    "description": f"Potential SSRF vulnerability in parameter '{param}'"
                                }
                                plugin_results["findings"].append(finding)
                                plugin_results["vulnerable_endpoints"].append(endpoint)
                    
                    except Exception as e:
                        # Some errors might indicate SSRF (timeout, connection refused, etc.)
                        if "timeout" in str(e).lower() or "connection" in str(e).lower():
                            finding = {
                                "url": test_url,
                                "parameter": param,
                                "payload": payload,
                                "error": str(e),
                                "severity": "medium",
                                "description": f"Potential SSRF (error response) in parameter '{param}'"
                            }
                            plugin_results["findings"].append(finding)
    
    plugin_results["total_tested"] = len(plugin_results["tested_urls"])
    plugin_results["total_findings"] = len(plugin_results["findings"])
    
    return plugin_results

async def check_ssrf_response(response: aiohttp.ClientResponse, payload: str) -> bool:
    """Check if response indicates SSRF vulnerability"""
    try:
        # Check response status
        if response.status in [200, 201, 202, 203, 204, 205, 206]:
            # Check response content for SSRF indicators
            content = await response.text()
            
            # Look for indicators that the server made a request
            indicators = [
                "127.0.0.1",
                "localhost",
                "internal",
                "private",
                "metadata",
                "aws",
                "google",
                "azure",
                "cloud",
                "ec2",
                "instance",
                "hostname",
                "ip-",
                "private-ip"
            ]
            
            for indicator in indicators:
                if indicator.lower() in content.lower():
                    return True
            
            # Check if response contains the payload
            if payload in content:
                return True
        
        # Check for specific error responses that might indicate SSRF
        elif response.status in [400, 403, 500, 502, 503]:
            content = await response.text()
            if any(indicator in content.lower() for indicator in ["internal", "private", "localhost"]):
                return True
    
    except Exception:
        pass
    
    return False 