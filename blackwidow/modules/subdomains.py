"""
Subdomain discovery module for BlackWidow
Performs passive and brute force subdomain enumeration
"""

import asyncio
import json
import re
from typing import List, Set, Optional
import aiohttp
import dns.resolver
from tqdm import tqdm

from utils.logger import Logger
from utils.helpers import make_request, get_common_subdomains, remove_duplicates, resolve_domain


class SubdomainFinder:
    """Subdomain discovery using multiple techniques"""
    
    def __init__(self):
        self.logger = Logger()
        self.session = None
        self.discovered_subdomains = set()
    
    async def __aenter__(self):
        """Async context manager entry"""
        self.session = aiohttp.ClientSession()
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit"""
        if self.session:
            await self.session.close()
    
    async def find_subdomains(self, domain: str) -> List[str]:
        """Main method to find subdomains using all available techniques"""
        self.logger.info(f"Starting subdomain discovery for {domain}")
        
        # Initialize session if not already done
        if not self.session:
            self.session = aiohttp.ClientSession()
        
        try:
            # Passive enumeration
            passive_subdomains = await self.passive_enumeration(domain)
            self.discovered_subdomains.update(passive_subdomains)
            
            # DNS brute force
            brute_subdomains = await self.brute_force_subdomains(domain)
            self.discovered_subdomains.update(brute_subdomains)
            
            # Certificate transparency
            ct_subdomains = await self.certificate_transparency_search(domain)
            self.discovered_subdomains.update(ct_subdomains)
            
            # DNS zone transfer (if possible)
            zone_subdomains = await self.dns_zone_transfer(domain)
            self.discovered_subdomains.update(zone_subdomains)
            
            # Validate subdomains
            valid_subdomains = await self.validate_subdomains(list(self.discovered_subdomains))
            
            self.logger.success(f"Found {len(valid_subdomains)} valid subdomains")
            return valid_subdomains
            
        except Exception as e:
            self.logger.error(f"Error during subdomain discovery: {e}")
            return []
    
    async def passive_enumeration(self, domain: str) -> List[str]:
        """Passive subdomain enumeration using various sources"""
        self.logger.info("Performing passive enumeration...")
        subdomains = set()
        
        # Search engines and various APIs
        sources = [
            f"https://crt.sh/?q=%.{domain}&output=json",
            f"https://dns.bufferover.run/dns?q=.{domain}",
            f"https://api.hackertarget.com/hostsearch/?q={domain}",
            f"https://api.threatcrowd.org/v2/domain/report/?domain={domain}"
        ]
        
        tasks = []
        for source in sources:
            task = self.fetch_from_source(source, domain)
            tasks.append(task)
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        for result in results:
            if isinstance(result, list):
                subdomains.update(result)
        
        return list(subdomains)
    
    async def fetch_from_source(self, url: str, domain: str) -> List[str]:
        """Fetch subdomains from a specific source"""
        try:
            response = await make_request(url, session=self.session)
            if not response:
                return []
            
            subdomains = []
            
            if "crt.sh" in url:
                # Parse crt.sh JSON response
                try:
                    data = json.loads(response["text"])
                    for entry in data:
                        if "name_value" in entry:
                            names = entry["name_value"].split("\n")
                            for name in names:
                                if name.endswith(f".{domain}"):
                                    subdomains.append(name)
                except:
                    pass
            
            elif "bufferover.run" in url:
                # Parse BufferOver.run response
                try:
                    data = json.loads(response["text"])
                    if "FDNS_A" in data:
                        for record in data["FDNS_A"]:
                            if record.endswith(f".{domain}"):
                                subdomains.append(record)
                except:
                    pass
            
            elif "hackertarget.com" in url:
                # Parse HackerTarget response
                lines = response["text"].split("\n")
                for line in lines:
                    if "," in line and domain in line:
                        subdomain = line.split(",")[0]
                        if subdomain.endswith(f".{domain}"):
                            subdomains.append(subdomain)
            
            elif "threatcrowd.org" in url:
                # Parse ThreatCrowd response
                try:
                    data = json.loads(response["text"])
                    if "subdomains" in data:
                        for subdomain in data["subdomains"]:
                            if subdomain.endswith(f".{domain}"):
                                subdomains.append(subdomain)
                except:
                    pass
            
            return subdomains
            
        except Exception as e:
            self.logger.debug(f"Error fetching from {url}: {e}")
            return []
    
    async def certificate_transparency_search(self, domain: str) -> List[str]:
        """Search certificate transparency logs for subdomains"""
        self.logger.info("Searching certificate transparency logs...")
        subdomains = set()
        
        # Use crt.sh API for certificate transparency
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        
        try:
            response = await make_request(url, session=self.session)
            if response and response["status"] == 200:
                data = json.loads(response["text"])
                for entry in data:
                    if "name_value" in entry:
                        names = entry["name_value"].split("\n")
                        for name in names:
                            name = name.strip()
                            if name.endswith(f".{domain}"):
                                subdomains.add(name)
        except Exception as e:
            self.logger.debug(f"Error in certificate transparency search: {e}")
        
        return list(subdomains)
    
    async def dns_zone_transfer(self, domain: str) -> List[str]:
        """Attempt DNS zone transfer"""
        self.logger.info("Attempting DNS zone transfer...")
        subdomains = set()
        
        try:
            # Get nameservers
            nameservers = dns.resolver.resolve(domain, 'NS')
            
            for ns in nameservers:
                try:
                    # Attempt zone transfer
                    zone = dns.zone.from_xfr(dns.query.xfr(str(ns), domain))
                    for name, node in zone.nodes.items():
                        subdomain = f"{name}.{domain}"
                        subdomains.add(subdomain)
                except Exception:
                    # Zone transfer usually fails, this is expected
                    pass
                    
        except Exception as e:
            self.logger.debug(f"Zone transfer failed (expected): {e}")
        
        return list(subdomains)
    
    async def brute_force_subdomains(self, domain: str) -> List[str]:
        """Brute force subdomains using common wordlist"""
        self.logger.info("Performing subdomain brute force...")
        subdomains = set()
        
        # Get common subdomains
        wordlist = get_common_subdomains()
        
        # Create tasks for concurrent DNS resolution
        tasks = []
        for subdomain in wordlist:
            full_domain = f"{subdomain}.{domain}"
            task = self.resolve_subdomain(full_domain)
            tasks.append(task)
        
        # Process in chunks to avoid overwhelming
        chunk_size = 50
        for i in range(0, len(tasks), chunk_size):
            chunk = tasks[i:i + chunk_size]
            results = await asyncio.gather(*chunk, return_exceptions=True)
            
            for j, result in enumerate(results):
                if result and isinstance(result, str):
                    subdomains.add(result)
            
            # Small delay between chunks
            await asyncio.sleep(0.1)
        
        return list(subdomains)
    
    async def resolve_subdomain(self, subdomain: str) -> Optional[str]:
        """Resolve a single subdomain"""
        try:
            ip = await resolve_domain(subdomain)
            if ip:
                return subdomain
        except Exception:
            pass
        return None
    
    async def validate_subdomains(self, subdomains: List[str]) -> List[str]:
        """Validate discovered subdomains by resolving them"""
        self.logger.info("Validating discovered subdomains...")
        valid_subdomains = []
        
        # Create tasks for concurrent validation
        tasks = []
        for subdomain in subdomains:
            task = self.validate_single_subdomain(subdomain)
            tasks.append(task)
        
        # Process with progress bar
        with tqdm(total=len(tasks), desc="Validating subdomains") as pbar:
            for i in range(0, len(tasks), 50):  # Process in chunks
                chunk = tasks[i:i + 50]
                results = await asyncio.gather(*chunk, return_exceptions=True)
                
                for result in results:
                    if result:
                        valid_subdomains.append(result)
                    pbar.update(1)
                
                await asyncio.sleep(0.1)  # Small delay
        
        return remove_duplicates(valid_subdomains)
    
    async def validate_single_subdomain(self, subdomain: str) -> Optional[str]:
        """Validate a single subdomain"""
        try:
            ip = await resolve_domain(subdomain)
            if ip:
                return subdomain
        except Exception:
            pass
        return None
    
    def extract_subdomains_from_text(self, text: str, domain: str) -> List[str]:
        """Extract subdomains from text using regex"""
        pattern = rf'([a-zA-Z0-9]([a-zA-Z0-9\-]{{0,61}}[a-zA-Z0-9])?\.)+{re.escape(domain)}'
        matches = re.findall(pattern, text)
        return [match[0] for match in matches if match[0].endswith(f".{domain}")] 