"""
Technology detection module for BlackWidow
Detects web technologies using headers and builtwith API
"""

import asyncio
import json
import re
from typing import Dict, List, Optional, Set
import aiohttp
from bs4 import BeautifulSoup

from utils.logger import Logger
from utils.helpers import make_request, clean_url


class TechDetector:
    """Technology detection using multiple methods"""
    
    def __init__(self):
        self.logger = Logger()
        self.session = None
        
        # Technology signatures
        self.tech_signatures = {
            "web_servers": {
                "Apache": ["Server: Apache", "X-Powered-By: Apache"],
                "Nginx": ["Server: nginx", "X-Powered-By: nginx"],
                "IIS": ["Server: Microsoft-IIS", "X-Powered-By: ASP.NET"],
                "LiteSpeed": ["Server: LiteSpeed"],
                "Cloudflare": ["Server: cloudflare", "CF-Ray"],
                "Caddy": ["Server: Caddy"]
            },
            "frameworks": {
                "Laravel": ["X-Powered-By: PHP/Laravel", "laravel_session"],
                "Django": ["X-Powered-By: Python/Django", "csrftoken"],
                "Rails": ["X-Powered-By: Ruby on Rails", "_rails_session"],
                "Express": ["X-Powered-By: Express", "express"],
                "Flask": ["X-Powered-By: Flask", "flask"],
                "Spring": ["X-Powered-By: Spring", "JSESSIONID"],
                "ASP.NET": ["X-Powered-By: ASP.NET", "ASP.NET_SessionId"],
                "WordPress": ["wp-content", "wp-includes", "wp-admin"],
                "Drupal": ["Drupal", "drupal"],
                "Joomla": ["Joomla", "joomla"]
            },
            "cms": {
                "WordPress": ["wp-content", "wp-includes", "wp-admin", "wp-json"],
                "Drupal": ["Drupal", "drupal", "sites/default"],
                "Joomla": ["Joomla", "joomla", "components/com_"],
                "Magento": ["Magento", "magento", "skin/frontend"],
                "Shopify": ["Shopify", "shopify", "cdn.shopify.com"],
                "WooCommerce": ["woocommerce", "wc-"],
                "Squarespace": ["Squarespace", "squarespace"],
                "Wix": ["Wix", "wix", "wixsite.com"]
            },
            "languages": {
                "PHP": ["X-Powered-By: PHP", "PHPSESSID", ".php"],
                "Python": ["X-Powered-By: Python", "python", "wsgi"],
                "Node.js": ["X-Powered-By: Node.js", "node", "express"],
                "Java": ["X-Powered-By: Java", "JSESSIONID", "java"],
                "Ruby": ["X-Powered-By: Ruby", "ruby", "rack"],
                "ASP.NET": ["X-Powered-By: ASP.NET", "ASP.NET_SessionId"],
                "Go": ["X-Powered-By: Go", "go", "golang"]
            },
            "databases": {
                "MySQL": ["mysql", "mysqli"],
                "PostgreSQL": ["postgresql", "postgres"],
                "MongoDB": ["mongodb", "mongo"],
                "Redis": ["redis", "rediss"],
                "SQLite": ["sqlite", "sqlite3"]
            },
            "security": {
                "Cloudflare": ["CF-Ray", "cloudflare", "__cfduid"],
                "AWS": ["X-Amz", "aws", "amazonaws.com"],
                "Google Cloud": ["googleapis.com", "googleusercontent.com"],
                "Azure": ["azure", "microsoft.com"],
                "Fastly": ["fastly", "X-Fastly"],
                "Akamai": ["akamai", "X-Akamai"],
                "Imperva": ["incap_ses", "visid_incap"],
                "Sucuri": ["sucuri", "X-Sucuri"]
            }
        }
    
    async def __aenter__(self):
        """Async context manager entry"""
        self.session = aiohttp.ClientSession()
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit"""
        if self.session:
            await self.session.close()
    
    async def detect_technologies(self, target: str) -> Dict[str, List[str]]:
        """Main method to detect technologies"""
        self.logger.info(f"Starting technology detection for {target}")
        
        # Initialize session if not already done
        if not self.session:
            self.session = aiohttp.ClientSession()
        
        try:
            # Clean target URL
            target_url = clean_url(target)
            
            # Detect technologies using multiple methods
            header_techs = await self.detect_from_headers(target_url)
            html_techs = await self.detect_from_html(target_url)
            builtwith_techs = await self.detect_from_builtwith(target_url)
            
            # Combine all results
            all_technologies = {}
            for tech_type in ["web_servers", "frameworks", "cms", "languages", "databases", "security"]:
                all_techs = set()
                all_techs.update(header_techs.get(tech_type, []))
                all_techs.update(html_techs.get(tech_type, []))
                all_techs.update(builtwith_techs.get(tech_type, []))
                if all_techs:
                    all_technologies[tech_type] = list(all_techs)
            
            self.logger.success(f"Detected {sum(len(techs) for techs in all_technologies.values())} technologies")
            return all_technologies
            
        except Exception as e:
            self.logger.error(f"Error during technology detection: {e}")
            return {}
    
    async def detect_from_headers(self, url: str) -> Dict[str, List[str]]:
        """Detect technologies from HTTP headers"""
        self.logger.info("Analyzing HTTP headers...")
        detected_techs = {tech_type: [] for tech_type in self.tech_signatures.keys()}
        
        try:
            # Make request to get headers
            response = await make_request(url, session=self.session)
            if not response:
                return detected_techs
            
            headers = response.get("headers", {})
            headers_text = "\n".join([f"{k}: {v}" for k, v in headers.items()])
            
            # Check each technology category
            for tech_type, signatures in self.tech_signatures.items():
                for tech_name, patterns in signatures.items():
                    for pattern in patterns:
                        if pattern.lower() in headers_text.lower():
                            detected_techs[tech_type].append(tech_name)
                            break
            
            # Remove duplicates
            for tech_type in detected_techs:
                detected_techs[tech_type] = list(set(detected_techs[tech_type]))
            
        except Exception as e:
            self.logger.debug(f"Error in header analysis: {e}")
        
        return detected_techs
    
    async def detect_from_html(self, url: str) -> Dict[str, List[str]]:
        """Detect technologies from HTML content"""
        self.logger.info("Analyzing HTML content...")
        detected_techs = {tech_type: [] for tech_type in self.tech_signatures.keys()}
        
        try:
            # Make request to get HTML
            response = await make_request(url, session=self.session)
            if not response:
                return detected_techs
            
            html_content = response.get("text", "")
            
            # Parse HTML with BeautifulSoup
            soup = BeautifulSoup(html_content, 'html.parser')
            
            # Check for technology signatures in HTML
            for tech_type, signatures in self.tech_signatures.items():
                for tech_name, patterns in signatures.items():
                    for pattern in patterns:
                        if pattern.lower() in html_content.lower():
                            detected_techs[tech_type].append(tech_name)
                            break
            
            # Additional checks for specific technologies
            await self.check_specific_technologies(soup, detected_techs)
            
            # Remove duplicates
            for tech_type in detected_techs:
                detected_techs[tech_type] = list(set(detected_techs[tech_type]))
            
        except Exception as e:
            self.logger.debug(f"Error in HTML analysis: {e}")
        
        return detected_techs
    
    async def check_specific_technologies(self, soup: BeautifulSoup, detected_techs: Dict[str, List[str]]):
        """Check for specific technology indicators"""
        
        # Check for JavaScript frameworks
        scripts = soup.find_all("script", src=True)
        for script in scripts:
            src = script.get("src", "").lower()
            
            if "react" in src or "react.js" in src:
                detected_techs["frameworks"].append("React")
            elif "vue" in src or "vue.js" in src:
                detected_techs["frameworks"].append("Vue.js")
            elif "angular" in src:
                detected_techs["frameworks"].append("Angular")
            elif "jquery" in src:
                detected_techs["frameworks"].append("jQuery")
            elif "bootstrap" in src:
                detected_techs["frameworks"].append("Bootstrap")
        
        # Check for meta tags
        meta_tags = soup.find_all("meta")
        for meta in meta_tags:
            content = meta.get("content", "").lower()
            name = meta.get("name", "").lower()
            
            if "generator" in name:
                if "wordpress" in content:
                    detected_techs["cms"].append("WordPress")
                elif "drupal" in content:
                    detected_techs["cms"].append("Drupal")
                elif "joomla" in content:
                    detected_techs["cms"].append("Joomla")
                elif "magento" in content:
                    detected_techs["cms"].append("Magento")
        
        # Check for common paths
        links = soup.find_all("a", href=True)
        for link in links:
            href = link.get("href", "").lower()
            
            if "/wp-" in href:
                detected_techs["cms"].append("WordPress")
            elif "/drupal" in href or "/sites/" in href:
                detected_techs["cms"].append("Drupal")
            elif "/joomla" in href or "/components/com_" in href:
                detected_techs["cms"].append("Joomla")
    
    async def detect_from_builtwith(self, url: str) -> Dict[str, List[str]]:
        """Detect technologies using builtwith API"""
        self.logger.info("Querying BuiltWith API...")
        detected_techs = {tech_type: [] for tech_type in self.tech_signatures.keys()}
        
        try:
            # BuiltWith API endpoint
            api_url = f"https://api.builtwith.com/v20/api.json?KEY=YOUR_API_KEY&LOOKUP={url}"
            
            # Note: BuiltWith requires API key, so this is a placeholder
            # In a real implementation, you would need a valid API key
            response = await make_request(api_url, session=self.session)
            
            if response and response.get("status") == 200:
                try:
                    data = json.loads(response["text"])
                    # Parse BuiltWith response and map to our categories
                    # This is a simplified example
                    if "Results" in data:
                        for result in data["Results"]:
                            if "Result" in result:
                                for tech in result["Result"].get("Paths", []):
                                    tech_name = tech.get("Name", "")
                                    tech_category = tech.get("Category", "")
                                    
                                    # Map BuiltWith categories to our categories
                                    if tech_category == "Web Servers":
                                        detected_techs["web_servers"].append(tech_name)
                                    elif tech_category == "Frameworks":
                                        detected_techs["frameworks"].append(tech_name)
                                    elif tech_category == "CMS":
                                        detected_techs["cms"].append(tech_name)
                                    elif tech_category == "Programming Languages":
                                        detected_techs["languages"].append(tech_name)
                                    elif tech_category == "Databases":
                                        detected_techs["databases"].append(tech_name)
                                    elif tech_category == "Security":
                                        detected_techs["security"].append(tech_name)
                except json.JSONDecodeError:
                    pass
                    
        except Exception as e:
            self.logger.debug(f"Error in BuiltWith API: {e}")
        
        return detected_techs
    
    async def detect_waf(self, url: str) -> List[str]:
        """Detect Web Application Firewall (WAF)"""
        waf_signatures = {
            "Cloudflare": ["CF-Ray", "cloudflare", "__cfduid"],
            "AWS WAF": ["X-Amz-Cf-Id", "aws", "amazonaws.com"],
            "Imperva": ["incap_ses", "visid_incap", "incapsula"],
            "Sucuri": ["sucuri", "X-Sucuri", "sucuri-js"],
            "Akamai": ["akamai", "X-Akamai", "aka-debug"],
            "Fastly": ["fastly", "X-Fastly", "Fastly-SSL"],
            "F5 BIG-IP": ["BIGipServer", "F5_HT", "X-WA"],
            "Barracuda": ["barra_counter_session", "barra_counter"],
            "Citrix": ["citrix", "ns_af", "X-Citrix"],
            "Palo Alto": ["pan_", "X-PAN", "paloalto"]
        }
        
        detected_wafs = []
        
        try:
            response = await make_request(url, session=self.session)
            if not response:
                return detected_wafs
            
            headers = response.get("headers", {})
            headers_text = "\n".join([f"{k}: {v}" for k, v in headers.items()])
            
            for waf_name, signatures in waf_signatures.items():
                for signature in signatures:
                    if signature.lower() in headers_text.lower():
                        detected_wafs.append(waf_name)
                        break
            
        except Exception as e:
            self.logger.debug(f"Error in WAF detection: {e}")
        
        return list(set(detected_wafs))
    
    async def get_technology_details(self, url: str) -> Dict[str, Dict]:
        """Get detailed technology information"""
        tech_details = {}
        
        try:
            response = await make_request(url, session=self.session)
            if not response:
                return tech_details
            
            headers = response.get("headers", {})
            
            # Server information
            server = headers.get("Server", "")
            if server:
                tech_details["server"] = {
                    "name": server,
                    "version": self.extract_version(server)
                }
            
            # Powered by information
            powered_by = headers.get("X-Powered-By", "")
            if powered_by:
                tech_details["powered_by"] = {
                    "technology": powered_by,
                    "version": self.extract_version(powered_by)
                }
            
            # Security headers
            security_headers = {}
            security_header_names = [
                "X-Frame-Options", "X-Content-Type-Options", "X-XSS-Protection",
                "Strict-Transport-Security", "Content-Security-Policy", "Referrer-Policy"
            ]
            
            for header_name in security_header_names:
                if header_name in headers:
                    security_headers[header_name] = headers[header_name]
            
            if security_headers:
                tech_details["security_headers"] = security_headers
            
        except Exception as e:
            self.logger.debug(f"Error getting technology details: {e}")
        
        return tech_details
    
    def extract_version(self, text: str) -> Optional[str]:
        """Extract version number from text"""
        import re
        version_pattern = r'(\d+\.\d+(?:\.\d+)?)'
        match = re.search(version_pattern, text)
        return match.group(1) if match else None 