"""
Vulnerability scanning module for BlackWidow
Checks for common web vulnerabilities and misconfigurations
"""

import asyncio
import re
from typing import List, Dict, Optional, Set
import aiohttp
from urllib.parse import urljoin, urlparse, parse_qs, urlencode
from tqdm import tqdm

from utils.logger import Logger
from utils.helpers import (
    make_request, clean_url, get_common_directories, 
    get_xss_payloads, get_sql_injection_payloads
)


class VulnerabilityScanner:
    """Vulnerability scanner for web applications"""
    
    def __init__(self):
        self.logger = Logger()
        self.session = None
        self.vulnerabilities = []
    
    async def __aenter__(self):
        """Async context manager entry"""
        self.session = aiohttp.ClientSession()
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit"""
        if self.session:
            await self.session.close()
    
    async def scan_vulnerabilities(self, target: str) -> List[Dict]:
        """Main method to scan for vulnerabilities"""
        self.logger.info(f"Starting vulnerability scan for {target}")
        
        # Initialize session if not already done
        if not self.session:
            self.session = aiohttp.ClientSession()
        
        try:
            # Clean target URL
            target_url = clean_url(target)
            
            # Run different vulnerability checks
            await self.check_open_directories(target_url)
            await self.check_reflected_parameters(target_url)
            await self.check_xss_vulnerabilities(target_url)
            await self.check_sql_injection(target_url)
            await self.check_information_disclosure(target_url)
            await self.check_misconfigurations(target_url)
            
            self.logger.success(f"Found {len(self.vulnerabilities)} potential vulnerabilities")
            return self.vulnerabilities
            
        except Exception as e:
            self.logger.error(f"Error during vulnerability scan: {e}")
            return []
    
    async def check_open_directories(self, base_url: str):
        """Check for open directories and sensitive files"""
        self.logger.info("Checking for open directories...")
        
        directories = get_common_directories()
        
        # Create tasks for concurrent checking
        tasks = []
        for directory in directories:
            url = urljoin(base_url, directory)
            task = self.check_single_directory(url, directory)
            tasks.append(task)
        
        # Process with progress bar
        with tqdm(total=len(tasks), desc="Checking directories") as pbar:
            for i in range(0, len(tasks), 20):  # Process in chunks
                chunk = tasks[i:i + 20]
                results = await asyncio.gather(*chunk, return_exceptions=True)
                
                for result in results:
                    if result and isinstance(result, dict):
                        self.vulnerabilities.append(result)
                    pbar.update(1)
                
                await asyncio.sleep(0.1)  # Small delay
    
    async def check_single_directory(self, url: str, path: str) -> Optional[Dict]:
        """Check if a single directory is accessible"""
        try:
            response = await make_request(url, session=self.session)
            if not response:
                return None
            
            status = response.get("status", 0)
            
            # Check for successful responses (200, 301, 302, 403)
            if status in [200, 301, 302, 403]:
                # Additional checks for sensitive files
                if any(sensitive in path.lower() for sensitive in [
                    "admin", "backup", "config", "db", "database", ".git", ".env", 
                    "robots.txt", "sitemap.xml", "crossdomain.xml"
                ]):
                    return {
                        "type": "open_directory",
                        "severity": "high",
                        "url": url,
                        "path": path,
                        "status": status,
                        "description": f"Potentially sensitive directory accessible: {path}"
                    }
                else:
                    return {
                        "type": "open_directory",
                        "severity": "medium",
                        "url": url,
                        "path": path,
                        "status": status,
                        "description": f"Directory accessible: {path}"
                    }
            
        except Exception as e:
            self.logger.debug(f"Error checking {url}: {e}")
        
        return None
    
    async def check_reflected_parameters(self, base_url: str):
        """Check for reflected parameters that could be vulnerable to XSS"""
        self.logger.info("Checking for reflected parameters...")
        
        try:
            # Get the main page to extract parameters
            response = await make_request(base_url, session=self.session)
            if not response:
                return
            
            # Extract parameters from URL
            parsed_url = urlparse(base_url)
            query_params = parse_qs(parsed_url.query)
            
            # Common parameter names to test
            test_params = [
                "q", "search", "query", "id", "page", "category", "tag",
                "name", "title", "description", "content", "message",
                "error", "msg", "status", "redirect", "url", "link"
            ]
            
            # Test each parameter
            for param in test_params:
                test_value = "BlackWidowTest"
                test_url = f"{base_url}?{param}={test_value}"
                
                response = await make_request(test_url, session=self.session)
                if response and test_value in response.get("text", ""):
                    self.vulnerabilities.append({
                        "type": "reflected_parameter",
                        "severity": "medium",
                        "url": test_url,
                        "parameter": param,
                        "description": f"Parameter '{param}' is reflected in response"
                    })
        
        except Exception as e:
            self.logger.debug(f"Error checking reflected parameters: {e}")
    
    async def check_xss_vulnerabilities(self, base_url: str):
        """Check for XSS vulnerabilities"""
        self.logger.info("Checking for XSS vulnerabilities...")
        
        xss_payloads = get_xss_payloads()
        
        # Common parameter names for XSS testing
        xss_params = ["q", "search", "query", "id", "name", "title", "content", "message"]
        
        for param in xss_params:
            for payload in xss_payloads[:5]:  # Test first 5 payloads per parameter
                test_url = f"{base_url}?{param}={payload}"
                
                try:
                    response = await make_request(test_url, session=self.session)
                    if response and payload in response.get("text", ""):
                        self.vulnerabilities.append({
                            "type": "xss",
                            "severity": "high",
                            "url": test_url,
                            "parameter": param,
                            "payload": payload,
                            "description": f"Potential XSS in parameter '{param}'"
                        })
                except Exception as e:
                    self.logger.debug(f"Error testing XSS for {param}: {e}")
    
    async def check_sql_injection(self, base_url: str):
        """Check for SQL injection vulnerabilities"""
        self.logger.info("Checking for SQL injection vulnerabilities...")
        
        sql_payloads = get_sql_injection_payloads()
        
        # Common parameter names for SQL injection testing
        sql_params = ["id", "user", "username", "email", "search", "query"]
        
        for param in sql_params:
            for payload in sql_payloads[:3]:  # Test first 3 payloads per parameter
                test_url = f"{base_url}?{param}={payload}"
                
                try:
                    response = await make_request(test_url, session=self.session)
                    if response:
                        # Check for SQL error messages
                        error_patterns = [
                            "sql syntax", "mysql", "oracle", "postgresql",
                            "sql server", "database error", "syntax error"
                        ]
                        
                        response_text = response.get("text", "").lower()
                        for pattern in error_patterns:
                            if pattern in response_text:
                                self.vulnerabilities.append({
                                    "type": "sql_injection",
                                    "severity": "critical",
                                    "url": test_url,
                                    "parameter": param,
                                    "payload": payload,
                                    "description": f"Potential SQL injection in parameter '{param}'"
                                })
                                break
                except Exception as e:
                    self.logger.debug(f"Error testing SQL injection for {param}: {e}")
    
    async def check_information_disclosure(self, base_url: str):
        """Check for information disclosure vulnerabilities"""
        self.logger.info("Checking for information disclosure...")
        
        # Common files that might disclose information
        info_files = [
            "/robots.txt",
            "/sitemap.xml",
            "/crossdomain.xml",
            "/clientaccesspolicy.xml",
            "/.well-known/security.txt",
            "/.env",
            "/config.php",
            "/wp-config.php",
            "/config/database.yml",
            "/application.properties",
            "/web.config",
            "/.htaccess",
            "/.git/config",
            "/.svn/entries"
        ]
        
        for file_path in info_files:
            url = urljoin(base_url, file_path)
            
            try:
                response = await make_request(url, session=self.session)
                if response and response.get("status") == 200:
                    self.vulnerabilities.append({
                        "type": "information_disclosure",
                        "severity": "medium",
                        "url": url,
                        "file": file_path,
                        "description": f"Sensitive file accessible: {file_path}"
                    })
            except Exception as e:
                self.logger.debug(f"Error checking {file_path}: {e}")
    
    async def check_misconfigurations(self, base_url: str):
        """Check for common misconfigurations"""
        self.logger.info("Checking for misconfigurations...")
        
        # Check for common misconfigurations
        checks = [
            {
                "url": f"{base_url}/phpinfo.php",
                "description": "PHP info file accessible",
                "severity": "high"
            },
            {
                "url": f"{base_url}/server-status",
                "description": "Apache server status accessible",
                "severity": "medium"
            },
            {
                "url": f"{base_url}/nginx_status",
                "description": "Nginx status accessible",
                "severity": "medium"
            },
            {
                "url": f"{base_url}/.git/HEAD",
                "description": "Git repository accessible",
                "severity": "high"
            },
            {
                "url": f"{base_url}/.svn/entries",
                "description": "SVN repository accessible",
                "severity": "medium"
            },
            {
                "url": f"{base_url}/backup/",
                "description": "Backup directory accessible",
                "severity": "high"
            },
            {
                "url": f"{base_url}/admin/",
                "description": "Admin directory accessible",
                "severity": "medium"
            }
        ]
        
        for check in checks:
            try:
                response = await make_request(check["url"], session=self.session)
                if response and response.get("status") in [200, 301, 302, 403]:
                    self.vulnerabilities.append({
                        "type": "misconfiguration",
                        "severity": check["severity"],
                        "url": check["url"],
                        "description": check["description"]
                    })
            except Exception as e:
                self.logger.debug(f"Error checking {check['url']}: {e}")
    
    async def check_cors_misconfiguration(self, base_url: str):
        """Check for CORS misconfigurations"""
        self.logger.info("Checking for CORS misconfigurations...")
        
        try:
            # Test with different origins
            test_origins = [
                "https://evil.com",
                "https://attacker.com",
                "null",
                "*"
            ]
            
            for origin in test_origins:
                headers = {
                    "Origin": origin,
                    "User-Agent": "BlackWidow/1.0"
                }
                
                response = await make_request(base_url, headers=headers, session=self.session)
                if response:
                    cors_header = response.get("headers", {}).get("Access-Control-Allow-Origin", "")
                    
                    if cors_header == "*" or origin in cors_header:
                        self.vulnerabilities.append({
                            "type": "cors_misconfiguration",
                            "severity": "medium",
                            "url": base_url,
                            "origin": origin,
                            "cors_header": cors_header,
                            "description": f"Potential CORS misconfiguration with origin: {origin}"
                        })
        
        except Exception as e:
            self.logger.debug(f"Error checking CORS: {e}")
    
    async def check_security_headers(self, base_url: str):
        """Check for missing security headers"""
        self.logger.info("Checking security headers...")
        
        try:
            response = await make_request(base_url, session=self.session)
            if not response:
                return
            
            headers = response.get("headers", {})
            missing_headers = []
            
            # Check for important security headers
            security_headers = {
                "X-Frame-Options": "Missing X-Frame-Options header (clickjacking protection)",
                "X-Content-Type-Options": "Missing X-Content-Type-Options header",
                "X-XSS-Protection": "Missing X-XSS-Protection header",
                "Strict-Transport-Security": "Missing HSTS header",
                "Content-Security-Policy": "Missing Content-Security-Policy header",
                "Referrer-Policy": "Missing Referrer-Policy header"
            }
            
            for header, description in security_headers.items():
                if header not in headers:
                    missing_headers.append(description)
            
            if missing_headers:
                self.vulnerabilities.append({
                    "type": "missing_security_headers",
                    "severity": "low",
                    "url": base_url,
                    "missing_headers": missing_headers,
                    "description": "Missing important security headers"
                })
        
        except Exception as e:
            self.logger.debug(f"Error checking security headers: {e}")
    
    def categorize_vulnerabilities(self) -> Dict[str, List[Dict]]:
        """Categorize vulnerabilities by type and severity"""
        categories = {
            "critical": [],
            "high": [],
            "medium": [],
            "low": []
        }
        
        for vuln in self.vulnerabilities:
            severity = vuln.get("severity", "medium")
            if severity in categories:
                categories[severity].append(vuln)
        
        return categories 