"""
Caching system for BlackWidow
Handles saving and loading scan results
"""

import json
import pickle
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, Optional
import asyncio

from utils.logger import Logger


class CacheManager:
    """Manage scan result caching"""
    
    def __init__(self):
        self.logger = Logger()
        self.cache_dir = Path(".blackwidow/sessions")
        self.cache_dir.mkdir(parents=True, exist_ok=True)
    
    def get_cache_path(self, domain: str) -> Path:
        """Get cache directory for a domain"""
        safe_domain = domain.replace('.', '_').replace('/', '_')
        return self.cache_dir / safe_domain
    
    def get_cache_file(self, domain: str, scan_type: str) -> Path:
        """Get cache file path for a specific scan"""
        cache_path = self.get_cache_path(domain)
        return cache_path / f"{scan_type}_results.json"
    
    def get_metadata_file(self, domain: str) -> Path:
        """Get metadata file path"""
        cache_path = self.get_cache_path(domain)
        return cache_path / "metadata.json"
    
    async def save_results(self, domain: str, scan_type: str, results: Dict[str, Any]) -> bool:
        """Save scan results to cache"""
        try:
            cache_path = self.get_cache_path(domain)
            cache_path.mkdir(parents=True, exist_ok=True)
            
            cache_file = self.get_cache_file(domain, scan_type)
            
            # Add metadata to results
            cached_data = {
                "domain": domain,
                "scan_type": scan_type,
                "timestamp": datetime.now().isoformat(),
                "results": results
            }
            
            with open(cache_file, 'w', encoding='utf-8') as f:
                json.dump(cached_data, f, indent=2, ensure_ascii=False)
            
            # Update metadata
            await self._update_metadata(domain, scan_type, datetime.now())
            
            self.logger.debug(f"Results cached: {cache_file}")
            return True
            
        except Exception as e:
            self.logger.error(f"Error saving cache: {e}")
            return False
    
    async def load_results(self, domain: str, scan_type: str) -> Optional[Dict[str, Any]]:
        """Load scan results from cache"""
        try:
            cache_file = self.get_cache_file(domain, scan_type)
            
            if not cache_file.exists():
                return None
            
            with open(cache_file, 'r', encoding='utf-8') as f:
                cached_data = json.load(f)
            
            # Check if cache is still valid (24 hours)
            timestamp = datetime.fromisoformat(cached_data["timestamp"])
            if (datetime.now() - timestamp).total_seconds() > 86400:  # 24 hours
                self.logger.debug(f"Cache expired for {scan_type}")
                return None
            
            self.logger.info(f"Loaded cached results for {scan_type}")
            return cached_data["results"]
            
        except Exception as e:
            self.logger.debug(f"Error loading cache: {e}")
            return None
    
    async def _update_metadata(self, domain: str, scan_type: str, timestamp: datetime) -> None:
        """Update metadata file"""
        try:
            metadata_file = self.get_metadata_file(domain)
            
            if metadata_file.exists():
                with open(metadata_file, 'r') as f:
                    metadata = json.load(f)
            else:
                metadata = {
                    "domain": domain,
                    "created": datetime.now().isoformat(),
                    "scans": {}
                }
            
            metadata["scans"][scan_type] = {
                "last_run": timestamp.isoformat(),
                "status": "completed"
            }
            
            with open(metadata_file, 'w') as f:
                json.dump(metadata, f, indent=2)
                
        except Exception as e:
            self.logger.debug(f"Error updating metadata: {e}")
    
    def get_cache_status(self, domain: str) -> Dict[str, Any]:
        """Get cache status for a domain"""
        try:
            metadata_file = self.get_metadata_file(domain)
            
            if not metadata_file.exists():
                return {"cached": False, "scans": {}}
            
            with open(metadata_file, 'r') as f:
                metadata = json.load(f)
            
            return {
                "cached": True,
                "domain": metadata["domain"],
                "created": metadata["created"],
                "scans": metadata["scans"]
            }
            
        except Exception as e:
            self.logger.debug(f"Error getting cache status: {e}")
            return {"cached": False, "scans": {}}
    
    async def clear_cache(self, domain: str) -> bool:
        """Clear all cache for a domain"""
        try:
            cache_path = self.get_cache_path(domain)
            
            if cache_path.exists():
                import shutil
                shutil.rmtree(cache_path)
                self.logger.info(f"Cleared cache for {domain}")
                return True
            
            return False
            
        except Exception as e:
            self.logger.error(f"Error clearing cache: {e}")
            return False
    
    async def list_cached_domains(self) -> list:
        """List all cached domains"""
        try:
            domains = []
            for cache_dir in self.cache_dir.iterdir():
                if cache_dir.is_dir():
                    metadata_file = cache_dir / "metadata.json"
                    if metadata_file.exists():
                        with open(metadata_file, 'r') as f:
                            metadata = json.load(f)
                        domains.append(metadata["domain"])
            
            return domains
            
        except Exception as e:
            self.logger.debug(f"Error listing cached domains: {e}")
            return []
    
    def get_cache_size(self, domain: str) -> int:
        """Get cache size in bytes for a domain"""
        try:
            cache_path = self.get_cache_path(domain)
            
            if not cache_path.exists():
                return 0
            
            total_size = 0
            for file_path in cache_path.rglob('*'):
                if file_path.is_file():
                    total_size += file_path.stat().st_size
            
            return total_size
            
        except Exception as e:
            self.logger.debug(f"Error getting cache size: {e}")
            return 0
    
    async def cleanup_old_cache(self, max_age_hours: int = 24) -> int:
        """Clean up old cache files"""
        try:
            cleaned_count = 0
            current_time = datetime.now()
            
            for cache_dir in self.cache_dir.iterdir():
                if cache_dir.is_dir():
                    metadata_file = cache_dir / "metadata.json"
                    
                    if metadata_file.exists():
                        with open(metadata_file, 'r') as f:
                            metadata = json.load(f)
                        
                        created_time = datetime.fromisoformat(metadata["created"])
                        age_hours = (current_time - created_time).total_seconds() / 3600
                        
                        if age_hours > max_age_hours:
                            import shutil
                            shutil.rmtree(cache_dir)
                            cleaned_count += 1
            
            if cleaned_count > 0:
                self.logger.info(f"Cleaned up {cleaned_count} old cache directories")
            
            return cleaned_count
            
        except Exception as e:
            self.logger.error(f"Error cleaning up cache: {e}")
            return 0 