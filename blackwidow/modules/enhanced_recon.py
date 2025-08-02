"""
Enhanced Reconnaissance Module for BlackWidow
Implements advanced reconnaissance techniques for comprehensive asset discovery
"""

import asyncio
import aiohttp
import subprocess
import hashlib
import re
import json
import os
import socket
from typing import List, Dict, Set, Optional, Tuple
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
import dns.resolver
from concurrent.futures import ThreadPoolExecutor
import requests
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

console = Console()

class EnhancedRecon:
    """Advanced reconnaissance module with multiple discovery techniques"""
    
    def __init__(self, domain: str, session: aiohttp.ClientSession):
        self.domain = domain
        self.session = session
        self.results = {
            "subdomains": [],
            "content_discovery": [],
            "parameters": [],
            "javascript_files": [],
            "favicon_hashes": [],
            "virtual_hosts": [],
            "technology_signatures": []
        }
        
        # Common wordlists for content discovery
        self.directory_wordlist = [
            "admin", "login", "dashboard", "api", "backup", "config", "debug",
            "dev", "test", "staging", "beta", "internal", "private", "secret",
            "admin-panel", "wp-admin", "administrator", "manage", "control",
            "system", "console", "shell", "terminal", "phpmyadmin", "cpanel",
            "webmail", "mail", "ftp", "ssh", "telnet", "vpn", "remote",
            ".git", ".svn", ".env", "robots.txt", "sitemap.xml", "crossdomain.xml",
            "clientaccesspolicy.xml", "security.txt", ".well-known", "humans.txt"
        ]
        
        # Parameter wordlist for fuzzing
        self.parameter_wordlist = [
            "id", "page", "search", "q", "query", "keyword", "term", "category",
            "product", "item", "user", "username", "email", "phone", "address",
            "file", "path", "url", "redirect", "next", "return", "callback",
            "jsonp", "json", "xml", "format", "output", "type", "mode",
            "action", "method", "func", "function", "cmd", "command", "exec",
            "eval", "system", "shell", "ping", "host", "port", "ip", "domain",
            "debug", "test", "dev", "admin", "user_id", "session_id", "token"
        ]
        
        # Technology signatures for detection
        self.tech_signatures = {
            "WordPress": ["wp-content", "wp-includes", "wp-admin", "wp-json"],
            "Drupal": ["drupal", "sites/default", "modules", "themes"],
            "Joomla": ["joomla", "components", "modules", "plugins"],
            "Laravel": ["laravel", "storage/logs", "bootstrap/cache"],
            "Django": ["django", "static/admin", "media"],
            "Rails": ["rails", "assets", "public"],
            "ASP.NET": ["asp.net", "web.config", "bin", "app_data"],
            "PHP": ["php", "index.php", ".php"],
            "Node.js": ["node_modules", "package.json", "npm"],
            "React": ["react", "jsx", "create-react-app"],
            "Angular": ["angular", "ng-", "angular.js"],
            "Vue.js": ["vue", "vue.js", "vue-router"],
            "Bootstrap": ["bootstrap", "bootstrap.css", "bootstrap.js"],
            "jQuery": ["jquery", "jquery.js", "$.ajax"],
            "Apache": ["apache", "server-status", "server-info"],
            "Nginx": ["nginx", "nginx.conf"],
            "IIS": ["iis", "web.config", "asp.net"]
        }

    async def run_amass_enumeration(self) -> List[str]:
        """Run Amass for comprehensive subdomain enumeration"""
        console.print("[bold blue]🔍 Running Amass enumeration...[/bold blue]")
        
        try:
            # Check if Amass is installed
            result = subprocess.run(["amass", "version"], capture_output=True, text=True)
            if result.returncode != 0:
                console.print("[yellow]⚠️  Amass not found. Install it for better results.[/yellow]")
                return []
            
            # Run Amass passive enumeration
            cmd = [
                "amass", "enum", "-passive", "-d", self.domain,
                "-timeout", "5", "-max-dns-queries", "1000"
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            
            if result.returncode == 0:
                subdomains = []
                for line in result.stdout.split('\n'):
                    if line.strip() and self.domain in line:
                        subdomain = line.strip()
                        if subdomain not in subdomains:
                            subdomains.append(subdomain)
                
                console.print(f"[green]✅ Amass found {len(subdomains)} subdomains[/green]")
                return subdomains
            else:
                console.print(f"[red]❌ Amass failed: {result.stderr}[/red]")
                return []
                
        except subprocess.TimeoutExpired:
            console.print("[yellow]⚠️  Amass timed out[/yellow]")
            return []
        except Exception as e:
            console.print(f"[red]❌ Amass error: {e}[/red]")
            return []

    async def content_discovery(self, base_url: str) -> List[Dict]:
        """Discover hidden content using directory brute-forcing"""
        console.print(f"[bold blue]📁 Running content discovery on {base_url}[/bold blue]")
        
        discovered_content = []
        
        async def check_path(path: str) -> Optional[Dict]:
            """Check if a path exists and return details"""
            url = urljoin(base_url, path)
            try:
                async with self.session.get(url, timeout=10) as response:
                    if response.status in [200, 301, 302, 403]:
                        return {
                            "url": url,
                            "status": response.status,
                            "size": len(await response.read()),
                            "path": path
                        }
            except:
                pass
            return None
        
        # Check common directories and files
        tasks = []
        for item in self.directory_wordlist:
            tasks.append(check_path(item))
            tasks.append(check_path(f"/{item}"))
            tasks.append(check_path(f"/{item}/"))
        
        # Run concurrent checks
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            task = progress.add_task("Checking paths...", total=len(tasks))
            
            for batch in [tasks[i:i+10] for i in range(0, len(tasks), 10)]:
                results = await asyncio.gather(*batch, return_exceptions=True)
                for result in results:
                    if isinstance(result, dict) and result:
                        discovered_content.append(result)
                progress.update(task, advance=len(batch))
        
        console.print(f"[green]✅ Found {len(discovered_content)} interesting paths[/green]")
        return discovered_content

    async def parameter_discovery(self, target_url: str) -> List[Dict]:
        """Discover hidden parameters using fuzzing"""
        console.print(f"[bold blue]🔍 Parameter discovery on {target_url}[/bold blue]")
        
        discovered_params = []
        
        async def test_parameter(param: str) -> Optional[Dict]:
            """Test a parameter for existence"""
            test_url = f"{target_url}?{param}=test"
            try:
                async with self.session.get(test_url, timeout=10) as response:
                    content = await response.text()
                    
                    # Check for different responses
                    original_response = await self.session.get(target_url)
                    original_content = await original_response.text()
                    
                    if len(content) != len(original_content):
                        return {
                            "parameter": param,
                            "url": test_url,
                            "response_size": len(content),
                            "original_size": len(original_content),
                            "difference": len(content) - len(original_content)
                        }
            except:
                pass
            return None
        
        # Test parameters
        tasks = []
        for param in self.parameter_wordlist:
            tasks.append(test_parameter(param))
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            task = progress.add_task("Testing parameters...", total=len(tasks))
            
            for batch in [tasks[i:i+5] for i in range(0, len(tasks), 5)]:
                results = await asyncio.gather(*batch, return_exceptions=True)
                for result in results:
                    if isinstance(result, dict) and result:
                        discovered_params.append(result)
                progress.update(task, advance=len(batch))
        
        console.print(f"[green]✅ Found {len(discovered_params)} potential parameters[/green]")
        return discovered_params

    async def javascript_analysis(self, base_url: str) -> List[Dict]:
        """Analyze JavaScript files for hidden endpoints and secrets"""
        console.print(f"[bold blue]📜 JavaScript analysis on {base_url}[/bold blue]")
        
        js_findings = []
        
        # Common JavaScript file patterns
        js_patterns = [
            "*.js", "*.min.js", "bundle.js", "app.js", "main.js", "script.js",
            "vendor.js", "chunk.js", "runtime.js", "polyfills.js"
        ]
        
        async def analyze_js_file(js_url: str) -> Optional[Dict]:
            """Analyze a JavaScript file for interesting content"""
            try:
                async with self.session.get(js_url, timeout=10) as response:
                    if response.status == 200:
                        content = await response.text()
                        
                        findings = {
                            "url": js_url,
                            "size": len(content),
                            "endpoints": [],
                            "secrets": [],
                            "comments": []
                        }
                        
                        # Extract endpoints (URLs)
                        url_pattern = r'["\'](https?://[^"\']+)["\']'
                        urls = re.findall(url_pattern, content)
                        findings["endpoints"] = list(set(urls))
                        
                        # Look for potential secrets
                        secret_patterns = [
                            r'["\'](api_key|apikey|secret|token|password|key)["\']\s*:\s*["\']([^"\']+)["\']',
                            r'(api_key|apikey|secret|token|password|key)\s*=\s*["\']([^"\']+)["\']',
                            r'["\']([a-zA-Z0-9]{32,})["\']',  # Long strings that might be tokens
                        ]
                        
                        for pattern in secret_patterns:
                            matches = re.findall(pattern, content, re.IGNORECASE)
                            for match in matches:
                                if isinstance(match, tuple):
                                    findings["secrets"].extend(match)
                                else:
                                    findings["secrets"].append(match)
                        
                        # Extract comments
                        comment_pattern = r'//.*$|/\*.*?\*/'
                        comments = re.findall(comment_pattern, content, re.MULTILINE | re.DOTALL)
                        findings["comments"] = comments[:10]  # Limit to first 10
                        
                        return findings
            except:
                pass
            return None
        
        # Find and analyze JS files
        tasks = []
        for pattern in js_patterns:
            js_url = urljoin(base_url, pattern)
            tasks.append(analyze_js_file(js_url))
        
        # Also check for JS files in HTML
        try:
            async with self.session.get(base_url) as response:
                if response.status == 200:
                    content = await response.text()
                    soup = BeautifulSoup(content, 'html.parser')
                    
                    for script in soup.find_all('script', src=True):
                        js_url = urljoin(base_url, script['src'])
                        tasks.append(analyze_js_file(js_url))
        except:
            pass
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            task = progress.add_task("Analyzing JavaScript...", total=len(tasks))
            
            for batch in [tasks[i:i+3] for i in range(0, len(tasks), 3)]:
                results = await asyncio.gather(*batch, return_exceptions=True)
                for result in results:
                    if isinstance(result, dict) and result:
                        js_findings.append(result)
                progress.update(task, advance=len(batch))
        
        console.print(f"[green]✅ Analyzed {len(js_findings)} JavaScript files[/green]")
        return js_findings

    async def favicon_hash_search(self, base_url: str) -> List[Dict]:
        """Search for favicon hash to find related assets"""
        console.print(f"[bold blue]🎯 Favicon hash analysis on {base_url}[/bold blue]")
        
        favicon_findings = []
        
        # Common favicon locations
        favicon_paths = [
            "/favicon.ico", "/favicon.png", "/favicon.jpg", "/favicon.gif",
            "/apple-touch-icon.png", "/icon.png", "/logo.png"
        ]
        
        async def get_favicon_hash(favicon_url: str) -> Optional[Dict]:
            """Get favicon and calculate its hash"""
            try:
                async with self.session.get(favicon_url, timeout=10) as response:
                    if response.status == 200:
                        content = await response.read()
                        if content:
                            # Calculate MD5 hash
                            hash_md5 = hashlib.md5(content).hexdigest()
                            
                            return {
                                "url": favicon_url,
                                "hash": hash_md5,
                                "size": len(content),
                                "content_type": response.headers.get('content-type', 'unknown')
                            }
            except:
                pass
            return None
        
        # Check favicon locations
        tasks = []
        for path in favicon_paths:
            favicon_url = urljoin(base_url, path)
            tasks.append(get_favicon_hash(favicon_url))
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            task = progress.add_task("Analyzing favicons...", total=len(tasks))
            
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for result in results:
                if isinstance(result, dict) and result:
                    favicon_findings.append(result)
            progress.update(task, advance=len(tasks))
        
        console.print(f"[green]✅ Found {len(favicon_findings)} favicon hashes[/green]")
        return favicon_findings

    async def virtual_host_discovery(self, ip_address: str) -> List[Dict]:
        """Discover virtual hosts on the target IP"""
        console.print(f"[bold blue]🌐 Virtual host discovery on {ip_address}[/bold blue]")
        
        vhost_findings = []
        
        # Common vhost patterns
        vhost_patterns = [
            "admin", "api", "dev", "test", "staging", "beta", "internal",
            "secure", "portal", "app", "web", "www", "mail", "ftp", "vpn",
            "dashboard", "console", "manage", "control", "system"
        ]
        
        async def test_vhost(vhost: str) -> Optional[Dict]:
            """Test a virtual host"""
            headers = {"Host": f"{vhost}.{self.domain}"}
            url = f"http://{ip_address}"
            
            try:
                async with self.session.get(url, headers=headers, timeout=10) as response:
                    if response.status in [200, 301, 302, 403]:
                        content = await response.text()
                        return {
                            "vhost": f"{vhost}.{self.domain}",
                            "ip": ip_address,
                            "status": response.status,
                            "size": len(content),
                            "server": response.headers.get('server', 'unknown')
                        }
            except:
                pass
            return None
        
        # Test virtual hosts
        tasks = []
        for vhost in vhost_patterns:
            tasks.append(test_vhost(vhost))
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            task = progress.add_task("Testing virtual hosts...", total=len(tasks))
            
            for batch in [tasks[i:i+5] for i in range(0, len(tasks), 5)]:
                results = await asyncio.gather(*batch, return_exceptions=True)
                for result in results:
                    if isinstance(result, dict) and result:
                        vhost_findings.append(result)
                progress.update(task, advance=len(batch))
        
        console.print(f"[green]✅ Found {len(vhost_findings)} virtual hosts[/green]")
        return vhost_findings

    async def technology_detection(self, base_url: str) -> Dict[str, List[str]]:
        """Detect technologies using multiple methods"""
        console.print(f"[bold blue]🔧 Technology detection on {base_url}[/bold blue]")
        
        detected_tech = {}
        
        try:
            async with self.session.get(base_url) as response:
                headers = dict(response.headers)
                content = await response.text()
                
                # Check headers for technology signatures
                for tech, signatures in self.tech_signatures.items():
                    for signature in signatures:
                        if signature.lower() in str(headers).lower():
                            if tech not in detected_tech:
                                detected_tech[tech] = []
                            detected_tech[tech].append(f"Header: {signature}")
                
                # Check content for technology signatures
                for tech, signatures in self.tech_signatures.items():
                    for signature in signatures:
                        if signature.lower() in content.lower():
                            if tech not in detected_tech:
                                detected_tech[tech] = []
                            detected_tech[tech].append(f"Content: {signature}")
                
                # Check for specific technologies
                if "wordpress" in content.lower():
                    detected_tech["WordPress"] = ["Detected in content"]
                if "drupal" in content.lower():
                    detected_tech["Drupal"] = ["Detected in content"]
                if "laravel" in content.lower():
                    detected_tech["Laravel"] = ["Detected in content"]
                if "react" in content.lower():
                    detected_tech["React"] = ["Detected in content"]
                if "angular" in content.lower():
                    detected_tech["Angular"] = ["Detected in content"]
                
        except Exception as e:
            console.print(f"[red]❌ Technology detection error: {e}[/red]")
        
        console.print(f"[green]✅ Detected {len(detected_tech)} technologies[/green]")
        return detected_tech

    async def run_enhanced_recon(self) -> Dict:
        """Run all enhanced reconnaissance techniques"""
        console.print(f"[bold green]🚀 Starting Enhanced Reconnaissance on {self.domain}[/bold green]")
        
        # Get IP address for virtual host discovery
        try:
            ip_address = socket.gethostbyname(self.domain)
        except:
            ip_address = None
        
        # Run all recon techniques
        tasks = [
            self.run_amass_enumeration(),
            self.content_discovery(f"https://{self.domain}"),
            self.parameter_discovery(f"https://{self.domain}"),
            self.javascript_analysis(f"https://{self.domain}"),
            self.favicon_hash_search(f"https://{self.domain}"),
            self.technology_detection(f"https://{self.domain}")
        ]
        
        if ip_address:
            tasks.append(self.virtual_host_discovery(ip_address))
        
        # Execute all tasks
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Compile results
        self.results["subdomains"] = results[0] if isinstance(results[0], list) else []
        self.results["content_discovery"] = results[1] if isinstance(results[1], list) else []
        self.results["parameters"] = results[2] if isinstance(results[2], list) else []
        self.results["javascript_files"] = results[3] if isinstance(results[3], list) else []
        self.results["favicon_hashes"] = results[4] if isinstance(results[4], list) else []
        self.results["technology_signatures"] = results[5] if isinstance(results[5], dict) else {}
        
        if len(results) > 6:
            self.results["virtual_hosts"] = results[6] if isinstance(results[6], list) else []
        
        return self.results

    def print_summary(self):
        """Print a summary of all findings"""
        console.print("\n[bold cyan]📊 Enhanced Reconnaissance Summary[/bold cyan]")
        
        table = Table(title="Reconnaissance Results")
        table.add_column("Category", style="cyan")
        table.add_column("Count", style="green")
        table.add_column("Highlights", style="yellow")
        
        # Subdomains
        subdomain_count = len(self.results["subdomains"])
        highlights = self.results["subdomains"][:3] if subdomain_count > 0 else ["None found"]
        table.add_row("Subdomains", str(subdomain_count), ", ".join(highlights))
        
        # Content Discovery
        content_count = len(self.results["content_discovery"])
        highlights = [item["path"] for item in self.results["content_discovery"][:3]] if content_count > 0 else ["None found"]
        table.add_row("Content Discovery", str(content_count), ", ".join(highlights))
        
        # Parameters
        param_count = len(self.results["parameters"])
        highlights = [item["parameter"] for item in self.results["parameters"][:3]] if param_count > 0 else ["None found"]
        table.add_row("Parameters", str(param_count), ", ".join(highlights))
        
        # JavaScript
        js_count = len(self.results["javascript_files"])
        highlights = [item["url"].split("/")[-1] for item in self.results["javascript_files"][:3]] if js_count > 0 else ["None found"]
        table.add_row("JavaScript Files", str(js_count), ", ".join(highlights))
        
        # Technologies
        tech_count = len(self.results["technology_signatures"])
        highlights = list(self.results["technology_signatures"].keys())[:3] if tech_count > 0 else ["None found"]
        table.add_row("Technologies", str(tech_count), ", ".join(highlights))
        
        # Virtual Hosts
        vhost_count = len(self.results["virtual_hosts"])
        highlights = [item["vhost"] for item in self.results["virtual_hosts"][:3]] if vhost_count > 0 else ["None found"]
        table.add_row("Virtual Hosts", str(vhost_count), ", ".join(highlights))
        
        console.print(table)
        console.print("\n[bold green]✅ Enhanced reconnaissance completed![/bold green]") 