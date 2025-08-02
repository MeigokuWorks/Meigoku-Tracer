"""
Port scanning module for BlackWidow
Performs async port scanning with service detection
"""

import asyncio
import socket
import nmap
from typing import List, Dict, Optional, Tuple
from concurrent.futures import ThreadPoolExecutor
from tqdm import tqdm

from utils.logger import Logger
from utils.helpers import get_common_ports, is_port_open, check_ssl_certificate, resolve_domain


class PortScanner:
    """Async port scanner with service detection"""
    
    def __init__(self):
        self.logger = Logger()
        self.nmap_scanner = nmap.PortScanner()
        self.executor = ThreadPoolExecutor(max_workers=100)
    
    async def scan_ports(self, target: str, ports: Optional[List[int]] = None) -> List[Dict]:
        """Main method to scan ports on target"""
        self.logger.info(f"Starting port scan for {target}")
        
        # Resolve target to IP
        ip = await resolve_domain(target)
        if not ip:
            self.logger.error(f"Could not resolve {target}")
            return []
        
        # Use common ports if none specified
        if ports is None:
            ports = get_common_ports()
        
        # Scan ports
        open_ports = await self.scan_ports_async(ip, ports)
        
        # Get service information
        services = await self.detect_services(ip, open_ports)
        
        # Check SSL certificates for HTTPS ports
        ssl_info = await self.check_ssl_certificates(target, open_ports)
        
        # Combine results
        results = []
        for port in open_ports:
            port_info = {
                "port": port,
                "service": services.get(port, "unknown"),
                "ssl_cert": ssl_info.get(port)
            }
            results.append(port_info)
        
        self.logger.success(f"Found {len(results)} open ports")
        return results
    
    async def scan_ports_async(self, ip: str, ports: List[int]) -> List[int]:
        """Scan ports asynchronously using socket connections"""
        self.logger.info(f"Scanning {len(ports)} ports on {ip}")
        
        # Create tasks for concurrent scanning
        tasks = []
        for port in ports:
            task = self.scan_single_port(ip, port)
            tasks.append(task)
        
        # Process with progress bar
        open_ports = []
        with tqdm(total=len(tasks), desc="Scanning ports") as pbar:
            for i in range(0, len(tasks), 50):  # Process in chunks
                chunk = tasks[i:i + 50]
                results = await asyncio.gather(*chunk, return_exceptions=True)
                
                for result in results:
                    if result and isinstance(result, int):
                        open_ports.append(result)
                    pbar.update(1)
                
                await asyncio.sleep(0.1)  # Small delay between chunks
        
        return sorted(open_ports)
    
    async def scan_single_port(self, ip: str, port: int) -> Optional[int]:
        """Scan a single port"""
        try:
            # Use ThreadPoolExecutor for socket operations
            loop = asyncio.get_event_loop()
            is_open = await loop.run_in_executor(
                self.executor, 
                is_port_open, 
                ip, 
                port, 
                1.0  # 1 second timeout
            )
            
            if is_open:
                return port
        except Exception:
            pass
        
        return None
    
    async def detect_services(self, ip: str, ports: List[int]) -> Dict[int, str]:
        """Detect services running on open ports"""
        if not ports:
            return {}
        
        self.logger.info("Detecting services...")
        services = {}
        
        # Use nmap for service detection
        try:
            # Convert ports list to string format for nmap
            ports_str = ",".join(map(str, ports))
            
            # Run nmap scan
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(
                self.executor,
                self.nmap_scanner.scan,
                ip,
                f"-p{ports_str}",
                "-sV",
                "--version-intensity",
                "5"
            )
            
            # Parse results
            if ip in self.nmap_scanner.all_hosts():
                for port in ports:
                    if str(port) in self.nmap_scanner[ip].all_tcp():
                        service_info = self.nmap_scanner[ip]['tcp'][port]
                        service_name = service_info.get('name', 'unknown')
                        service_product = service_info.get('product', '')
                        service_version = service_info.get('version', '')
                        
                        if service_product:
                            service = f"{service_name} {service_product} {service_version}".strip()
                        else:
                            service = service_name
                        
                        services[port] = service
            
        except Exception as e:
            self.logger.debug(f"Error in service detection: {e}")
            # Fallback to common port mappings
            services = self.get_common_services(ports)
        
        return services
    
    def get_common_services(self, ports: List[int]) -> Dict[int, str]:
        """Get common service names for ports"""
        common_services = {
            21: "ftp",
            22: "ssh",
            23: "telnet",
            25: "smtp",
            53: "dns",
            80: "http",
            110: "pop3",
            143: "imap",
            443: "https",
            993: "imaps",
            995: "pop3s",
            3306: "mysql",
            3389: "rdp",
            5900: "vnc",
            8080: "http-proxy",
            8443: "https-alt",
            9000: "http-proxy",
            9090: "http-proxy"
        }
        
        return {port: common_services.get(port, "unknown") for port in ports}
    
    async def check_ssl_certificates(self, target: str, ports: List[int]) -> Dict[int, Dict]:
        """Check SSL certificates for HTTPS ports"""
        ssl_ports = [443, 993, 995, 8443, 9443, 9444]
        ssl_info = {}
        
        for port in ports:
            if port in ssl_ports:
                try:
                    cert_info = await check_ssl_certificate(target, port)
                    if cert_info:
                        ssl_info[port] = cert_info
                except Exception as e:
                    self.logger.debug(f"Error checking SSL cert for port {port}: {e}")
        
        return ssl_info
    
    async def scan_port_range(self, target: str, start_port: int, end_port: int) -> List[Dict]:
        """Scan a range of ports"""
        ports = list(range(start_port, end_port + 1))
        return await self.scan_ports(target, ports)
    
    async def quick_scan(self, target: str) -> List[Dict]:
        """Quick scan of most common ports"""
        common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995, 3306, 3389, 8080, 8443]
        return await self.scan_ports(target, common_ports)
    
    async def full_scan(self, target: str) -> List[Dict]:
        """Full scan of all ports (1-65535)"""
        self.logger.warning("Full port scan may take a long time...")
        
        # Split into chunks for better performance
        chunk_size = 1000
        all_results = []
        
        for start in range(1, 65536, chunk_size):
            end = min(start + chunk_size - 1, 65535)
            ports = list(range(start, end + 1))
            
            chunk_results = await self.scan_ports(target, ports)
            all_results.extend(chunk_results)
            
            # Small delay between chunks
            await asyncio.sleep(0.5)
        
        return all_results
    
    def get_service_details(self, ip: str, port: int) -> Dict:
        """Get detailed service information for a specific port"""
        try:
            if ip in self.nmap_scanner.all_hosts() and str(port) in self.nmap_scanner[ip].all_tcp():
                service_info = self.nmap_scanner[ip]['tcp'][port]
                return {
                    "name": service_info.get('name', 'unknown'),
                    "product": service_info.get('product', ''),
                    "version": service_info.get('version', ''),
                    "extrainfo": service_info.get('extrainfo', ''),
                    "state": service_info.get('state', ''),
                    "reason": service_info.get('reason', '')
                }
        except Exception:
            pass
        
        return {"name": "unknown", "product": "", "version": "", "extrainfo": "", "state": "open", "reason": ""}
    
    async def scan_multiple_targets(self, targets: List[str], ports: Optional[List[int]] = None) -> Dict[str, List[Dict]]:
        """Scan multiple targets concurrently"""
        self.logger.info(f"Scanning {len(targets)} targets")
        
        tasks = []
        for target in targets:
            task = self.scan_ports(target, ports)
            tasks.append(task)
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Combine results
        combined_results = {}
        for i, result in enumerate(results):
            if isinstance(result, list):
                combined_results[targets[i]] = result
            else:
                self.logger.error(f"Error scanning {targets[i]}: {result}")
                combined_results[targets[i]] = []
        
        return combined_results 