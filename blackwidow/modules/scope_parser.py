"""
Scope parser module for BlackWidow
Handles scope validation for bug bounty programs
"""

import json
import re
from pathlib import Path
from typing import List, Set, Dict, Optional, Union
from urllib.parse import urlparse

from utils.logger import Logger


class ScopeParser:
    """Parse and validate scope for bug bounty programs"""
    
    def __init__(self):
        self.logger = Logger()
        self.allowed_domains: Set[str] = set()
        self.allowed_ips: Set[str] = set()
        self.wildcard_domains: Set[str] = set()
        self.excluded_domains: Set[str] = set()
        self.excluded_ips: Set[str] = set()
    
    async def load_scope(self, scope_file: str) -> bool:
        """Load scope from file (txt or json)"""
        self.logger.info(f"Loading scope from {scope_file}")
        
        try:
            scope_path = Path(scope_file)
            if not scope_path.exists():
                self.logger.error(f"Scope file not found: {scope_file}")
                return False
            
            if scope_path.suffix.lower() == '.json':
                return await self._load_json_scope(scope_path)
            else:
                return await self._load_txt_scope(scope_path)
                
        except Exception as e:
            self.logger.error(f"Error loading scope: {e}")
            return False
    
    async def _load_json_scope(self, scope_path: Path) -> bool:
        """Load scope from JSON file (HackerOne/Intigriti format)"""
        try:
            with open(scope_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            # Handle different JSON formats
            if isinstance(data, dict):
                # HackerOne format
                if 'targets' in data:
                    for target in data['targets']:
                        await self._parse_target(target)
                # Intigriti format
                elif 'domains' in data:
                    for domain in data['domains']:
                        await self._parse_target(domain)
                # Custom format
                else:
                    for key, value in data.items():
                        if isinstance(value, str):
                            await self._parse_target(value)
                        elif isinstance(value, list):
                            for item in value:
                                await self._parse_target(item)
            
            elif isinstance(data, list):
                # Simple list format
                for item in data:
                    await self._parse_target(item)
            
            self.logger.success(f"Loaded scope: {len(self.allowed_domains)} domains, {len(self.allowed_ips)} IPs")
            return True
            
        except Exception as e:
            self.logger.error(f"Error parsing JSON scope: {e}")
            return False
    
    async def _load_txt_scope(self, scope_path: Path) -> bool:
        """Load scope from text file (one target per line)"""
        try:
            with open(scope_path, 'r', encoding='utf-8') as f:
                lines = f.readlines()
            
            for line in lines:
                line = line.strip()
                if line and not line.startswith('#'):
                    await self._parse_target(line)
            
            self.logger.success(f"Loaded scope: {len(self.allowed_domains)} domains, {len(self.allowed_ips)} IPs")
            return True
            
        except Exception as e:
            self.logger.error(f"Error parsing text scope: {e}")
            return False
    
    async def _parse_target(self, target: str) -> None:
        """Parse a single target and add to appropriate scope"""
        target = target.strip()
        if not target:
            return
        
        # Handle exclusions
        if target.startswith('!'):
            target = target[1:]
            await self._add_exclusion(target)
            return
        
        # Handle wildcards
        if '*' in target:
            self.wildcard_domains.add(target)
            return
        
        # Parse IP addresses
        if self._is_ip_address(target):
            self.allowed_ips.add(target)
            return
        
        # Parse domains
        if self._is_valid_domain(target):
            # Extract domain from URL if needed
            domain = self._extract_domain(target)
            if domain:
                self.allowed_domains.add(domain)
            return
        
        # Try to extract domain from various formats
        domain = self._extract_domain(target)
        if domain:
            self.allowed_domains.add(domain)
    
    async def _add_exclusion(self, target: str) -> None:
        """Add target to exclusion list"""
        if self._is_ip_address(target):
            self.excluded_ips.add(target)
        else:
            domain = self._extract_domain(target)
            if domain:
                self.excluded_domains.add(domain)
    
    def is_in_scope(self, target: str) -> bool:
        """Check if target is within scope"""
        # Check exclusions first
        if self._is_excluded(target):
            return False
        
        # Check IP addresses
        if self._is_ip_address(target):
            return target in self.allowed_ips
        
        # Extract domain from target
        domain = self._extract_domain(target)
        if not domain:
            return False
        
        # Check exact domain matches
        if domain in self.allowed_domains:
            return True
        
        # Check wildcard matches
        for wildcard in self.wildcard_domains:
            if self._matches_wildcard(domain, wildcard):
                return True
        
        return False
    
    def _is_excluded(self, target: str) -> bool:
        """Check if target is explicitly excluded"""
        # Check IP exclusions
        if self._is_ip_address(target):
            return target in self.excluded_ips
        
        # Check domain exclusions
        domain = self._extract_domain(target)
        if domain:
            return domain in self.excluded_domains
        
        return False
    
    def _is_ip_address(self, target: str) -> bool:
        """Check if target is an IP address"""
        ip_pattern = r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'
        return bool(re.match(ip_pattern, target))
    
    def _is_valid_domain(self, target: str) -> bool:
        """Check if target is a valid domain"""
        domain_pattern = r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$'
        return bool(re.match(domain_pattern, target))
    
    def _extract_domain(self, target: str) -> Optional[str]:
        """Extract domain from various target formats"""
        # Remove protocol
        if target.startswith(('http://', 'https://')):
            try:
                parsed = urlparse(target)
                return parsed.netloc
            except:
                return None
        
        # Remove path and query parameters
        if '/' in target:
            target = target.split('/')[0]
        
        # Remove port
        if ':' in target:
            target = target.split(':')[0]
        
        # Validate domain
        if self._is_valid_domain(target):
            return target.lower()
        
        return None
    
    def _matches_wildcard(self, domain: str, wildcard: str) -> bool:
        """Check if domain matches wildcard pattern"""
        # Convert wildcard to regex
        pattern = wildcard.replace('.', r'\.').replace('*', '.*')
        return bool(re.match(pattern, domain))
    
    def get_scope_summary(self) -> Dict[str, Union[int, List[str]]]:
        """Get summary of loaded scope"""
        return {
            "allowed_domains": len(self.allowed_domains),
            "allowed_ips": len(self.allowed_ips),
            "wildcard_domains": len(self.wildcard_domains),
            "excluded_domains": len(self.excluded_domains),
            "excluded_ips": len(self.excluded_ips),
            "total_targets": len(self.allowed_domains) + len(self.allowed_ips),
            "sample_domains": list(self.allowed_domains)[:5],  # First 5 domains
            "wildcards": list(self.wildcard_domains)
        }
    
    def validate_target(self, target: str) -> tuple[bool, str]:
        """Validate target and return (is_valid, reason)"""
        if not target:
            return False, "Empty target"
        
        if not self.is_in_scope(target):
            return False, f"Target '{target}' is not in scope"
        
        return True, "Target is valid and in scope"
    
    async def create_sample_scope_files(self) -> None:
        """Create sample scope files for reference"""
        # Sample HackerOne format
        hackerone_scope = {
            "targets": [
                "*.example.com",
                "https://api.example.com",
                "https://admin.example.com",
                "!staging.example.com",
                "192.168.1.0/24"
            ]
        }
        
        # Sample Intigriti format
        intigriti_scope = {
            "domains": [
                "example.com",
                "*.test.com",
                "https://api.test.com"
            ],
            "exclusions": [
                "staging.example.com",
                "dev.test.com"
            ]
        }
        
        # Sample text format
        text_scope = [
            "# Sample scope file",
            "*.example.com",
            "https://api.example.com",
            "https://admin.example.com",
            "!staging.example.com",
            "192.168.1.1",
            ""
        ]
        
        # Create sample files
        sample_dir = Path("samples")
        sample_dir.mkdir(exist_ok=True)
        
        with open(sample_dir / "hackerone_scope.json", 'w') as f:
            json.dump(hackerone_scope, f, indent=2)
        
        with open(sample_dir / "intigriti_scope.json", 'w') as f:
            json.dump(intigriti_scope, f, indent=2)
        
        with open(sample_dir / "scope.txt", 'w') as f:
            f.write('\n'.join(text_scope))
        
        self.logger.info("Sample scope files created in samples/ directory") 