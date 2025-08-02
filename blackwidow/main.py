#!/usr/bin/env python3
"""
BlackWidow - Modular Bug Bounty Hunting Tool
CLI entrypoint for performing recon and vulnerability checks
"""

import argparse
import asyncio
import signal
import sys
from pathlib import Path
from typing import List, Optional

# Import our modules
from modules.subdomains import SubdomainFinder
from modules.portscan import PortScanner
from modules.techdetect import TechDetector
from modules.vulnscan import VulnerabilityScanner
from modules.report import ReportGenerator
from modules.enhanced_recon import EnhancedRecon
from modules.scope_parser import ScopeParser
from utils.logger import Logger
from utils.helpers import setup_directories
from utils.cache import CacheManager
from utils.plugins import PluginManager
from ai.analyzer import analyze_findings


class BlackWidow:
    """Main BlackWidow class that orchestrates all scanning modules"""
    
    def __init__(self, domain: str, output_format: str = "json", scope_file: Optional[str] = None, no_cache: bool = False):
        self.domain = domain
        self.output_format = output_format
        self.scope_file = scope_file
        self.no_cache = no_cache
        self.logger = Logger()
        self.results = {}
        self.scan_start_time = None
        self.scan_end_time = None
        self.interrupted = False
        
        # Initialize modules
        self.subdomain_finder = SubdomainFinder()
        self.port_scanner = PortScanner()
        self.tech_detector = TechDetector()
        self.vuln_scanner = VulnerabilityScanner()
        self.report_generator = ReportGenerator()
        self.enhanced_recon = None  # Will be initialized when needed
        self.scope_parser = ScopeParser()
        self.cache_manager = CacheManager()
        self.plugin_manager = PluginManager()
        
        # Setup directories
        setup_directories()
        
        # Setup signal handlers
        self._setup_signal_handlers()
    
    def _setup_signal_handlers(self):
        """Setup signal handlers for graceful shutdown"""
        def signal_handler(signum, frame):
            self.interrupted = True
            self.logger.warning("Scan interrupted by user (Ctrl+C)")
            self.logger.info("Saving current progress...")
        
        signal.signal(signal.SIGINT, signal_handler)
        signal.signal(signal.SIGTERM, signal_handler)
    
    async def check_cache(self, scan_type: str) -> bool:
        """Check if cached results exist and ask user if they want to resume"""
        cache_status = self.cache_manager.get_cache_status(self.domain)
        
        if cache_status["cached"] and scan_type in cache_status["scans"]:
            self.logger.info(f"Found cached results for {self.domain}")
            self.logger.info("Cached scans:")
            for scan, info in cache_status["scans"].items():
                self.logger.info(f"  - {scan}: {info['last_run']}")
            
            # In a real implementation, you'd ask user input here
            # For now, we'll assume user wants to use cache
            return True
        
        return False
    
    async def run_scan(self, scan_type: str):
        """Run the specified scan type"""
        from datetime import datetime
        
        self.scan_start_time = datetime.now()
        self.logger.info(f"Starting BlackWidow scan for {self.domain}")
        
        # Load scope if provided
        if self.scope_file:
            scope_loaded = await self.scope_parser.load_scope(self.scope_file)
            if not scope_loaded:
                self.logger.error("Failed to load scope file. Exiting.")
                return False
            
            # Validate target is in scope
            is_valid, reason = self.scope_parser.validate_target(self.domain)
            if not is_valid:
                self.logger.error(f"Target validation failed: {reason}")
                return False
            
            self.logger.success(f"Target '{self.domain}' is in scope")
        
        try:
            # Check cache first (unless --no-cache is specified)
            use_cache = False if self.no_cache else await self.check_cache(scan_type)
            
            if use_cache:
                cached_results = await self.cache_manager.load_results(self.domain, scan_type)
                if cached_results:
                    self.results.update(cached_results)
                    self.logger.success("Using cached results")
                else:
                    use_cache = False
            
            if not use_cache:
                # Load plugins
                await self.plugin_manager.load_plugins()
                
                # Run scans
                if scan_type == "all":
                    await self.run_all_scans()
                elif scan_type == "subdomains":
                    await self.run_subdomain_scan()
                elif scan_type == "ports":
                    await self.run_port_scan()
                elif scan_type == "tech":
                    await self.run_tech_scan()
                elif scan_type == "vuln":
                    await self.run_vuln_scan()
                elif scan_type == "recon":
                    await self.run_enhanced_recon_scan()
                else:
                    self.logger.error(f"Unknown scan type: {scan_type}")
                    return False
                
                # Run plugins
                if not self.interrupted:
                    await self.run_plugins()
                
                # Cache results
                await self.cache_manager.save_results(self.domain, scan_type, self.results)
            
            # Generate report
            await self.generate_report()
            
            # Print scan summary
            await self.print_scan_summary()
            
            return True
        finally:
            # Clean up sessions
            await self.cleanup_sessions()
            await self.plugin_manager.cleanup_plugins()
            self.scan_end_time = datetime.now()
    
    async def run_plugins(self):
        """Run all loaded plugins"""
        if not self.plugin_manager.loaded_plugins:
            return
        
        self.logger.info("Running plugins...")
        
        # Create context for plugins
        context = {
            "domain": self.domain,
            "subdomains": self.results.get("subdomains", []),
            "session": self.subdomain_finder.session,  # Use existing session
            "results": self.results
        }
        
        # Run all plugins
        plugin_results = await self.plugin_manager.run_all_plugins(context)
        
        # Add plugin results to main results
        if plugin_results:
            self.results["plugin_results"] = plugin_results
            self.logger.success(f"Completed {len(plugin_results)} plugins")
        
        # Run AI analysis on findings
        await self.run_ai_analysis()
    
    async def run_ai_analysis(self):
        """Run AI analysis on scan findings"""
        try:
            # Prepare findings for analysis
            findings = {
                "subdomains": self.results.get("subdomains", []),
                "technologies": self._extract_technologies(),
                "headers": self.results.get("headers", {}),
                "params": self.results.get("params", []),
                "ports": self._extract_ports(),
                "vulnerabilities": self.results.get("vulnerabilities", [])
            }
            
            # Run AI analysis
            analysis = analyze_findings(findings)
            
            # Add analysis to results
            self.results["ai_analysis"] = analysis
            
            # Print AI insights
            self.logger.info("🤖 AI Analysis Results:")
            for key, values in analysis.items():
                if values:  # Only show sections with results
                    self.logger.info(f"  {key.replace('_', ' ').title()}:")
                    for value in values[:3]:  # Show first 3 items
                        self.logger.info(f"    • {value}")
                    if len(values) > 3:
                        self.logger.info(f"    ... and {len(values) - 3} more")
            
        except Exception as e:
            self.logger.debug(f"AI analysis error: {e}")
    
    def _extract_technologies(self) -> List[str]:
        """Extract technologies from results"""
        tech_list = []
        tech_stack = self.results.get("tech_stack", {})
        
        if isinstance(tech_stack, dict):
            for category, technologies in tech_stack.items():
                if isinstance(technologies, list):
                    tech_list.extend(technologies)
        
        return tech_list
    
    def _extract_ports(self) -> List[int]:
        """Extract ports from results"""
        ports = []
        port_results = self.results.get("ports", [])
        
        for port_info in port_results:
            if isinstance(port_info, dict) and "port" in port_info:
                ports.append(port_info["port"])
            elif isinstance(port_info, int):
                ports.append(port_info)
        
        return ports
    
    async def print_scan_summary(self):
        """Print a summary of scan results"""
        if not self.scan_start_time or not self.scan_end_time:
            return
        
        duration = self.scan_end_time - self.scan_start_time
        
        # Count findings
        subdomains_count = len(self.results.get("subdomains", []))
        ports_count = len(self.results.get("ports", []))
        vulns_count = len(self.results.get("vulnerabilities", []))
        
        # Count technologies
        tech_stack = self.results.get("tech_stack", {})
        if isinstance(tech_stack, dict):
            tech_count = sum(len(techs) for techs in tech_stack.values())
        else:
            tech_count = 0
        
        # Count plugin findings
        plugin_results = self.results.get("plugin_results", {})
        plugin_findings = 0
        for plugin_name, plugin_result in plugin_results.items():
            if isinstance(plugin_result, dict):
                plugin_findings += len(plugin_result.get("findings", []))
        
        # Print summary
        self.logger.info("=" * 50)
        self.logger.info("SCAN SUMMARY")
        self.logger.info("=" * 50)
        self.logger.info(f"Target: {self.domain}")
        self.logger.info(f"Duration: {duration}")
        self.logger.info(f"Subdomains Found: {subdomains_count}")
        self.logger.info(f"Open Ports: {ports_count}")
        self.logger.info(f"Technologies Detected: {tech_count}")
        self.logger.info(f"Vulnerabilities Found: {vulns_count}")
        self.logger.info(f"Plugin Findings: {plugin_findings}")
        
        if self.scope_file:
            scope_summary = self.scope_parser.get_scope_summary()
            self.logger.info(f"Scope Targets: {scope_summary['total_targets']}")
        
        if self.interrupted:
            self.logger.warning("Scan was interrupted - results may be incomplete")
        
        self.logger.info("=" * 50)
    
    async def cleanup_sessions(self):
        """Clean up all sessions"""
        try:
            if hasattr(self.subdomain_finder, 'session') and self.subdomain_finder.session:
                await self.subdomain_finder.session.close()
            if hasattr(self.tech_detector, 'session') and self.tech_detector.session:
                await self.tech_detector.session.close()
            if hasattr(self.vuln_scanner, 'session') and self.vuln_scanner.session:
                await self.vuln_scanner.session.close()
        except Exception as e:
            self.logger.debug(f"Error during session cleanup: {e}")
    
    async def run_all_scans(self):
        """Run all scan types sequentially"""
        self.logger.info("Running comprehensive scan...")
        
        # Run subdomain discovery first
        await self.run_subdomain_scan()
        
        # Run other scans on discovered subdomains
        if self.results.get("subdomains"):
            for subdomain in self.results["subdomains"]:
                self.logger.info(f"Scanning subdomain: {subdomain}")
                
                # Port scan
                await self.run_port_scan(target=subdomain)
                
                # Tech detection
                await self.run_tech_scan(target=subdomain)
                
                # Vulnerability scan
                await self.run_vuln_scan(target=subdomain)
        else:
            # Run scans on main domain
            await self.run_port_scan()
            await self.run_tech_scan()
            await self.run_vuln_scan()
    
    async def run_subdomain_scan(self):
        """Run subdomain discovery"""
        self.logger.info("Starting subdomain discovery...")
        subdomains = await self.subdomain_finder.find_subdomains(self.domain)
        self.results["subdomains"] = subdomains
        self.logger.success(f"Found {len(subdomains)} subdomains")
    
    async def run_port_scan(self, target: Optional[str] = None):
        """Run port scanning"""
        scan_target = target or self.domain
        self.logger.info(f"Starting port scan for {scan_target}...")
        ports = await self.port_scanner.scan_ports(scan_target)
        
        if target:
            if "port_scans" not in self.results:
                self.results["port_scans"] = {}
            self.results["port_scans"][target] = ports
        else:
            self.results["ports"] = ports
        
        self.logger.success(f"Found {len(ports)} open ports")
    
    async def run_tech_scan(self, target: Optional[str] = None):
        """Run technology detection"""
        scan_target = target or self.domain
        self.logger.info(f"Starting technology detection for {scan_target}...")
        tech_stack = await self.tech_detector.detect_technologies(scan_target)
        
        if target:
            if "tech_stacks" not in self.results:
                self.results["tech_stacks"] = {}
            self.results["tech_stacks"][target] = tech_stack
        else:
            self.results["tech_stack"] = tech_stack
        
        self.logger.success(f"Detected {len(tech_stack)} technologies")
    
    async def run_vuln_scan(self, target: Optional[str] = None):
        """Run vulnerability scanning"""
        scan_target = target or self.domain
        self.logger.info(f"Starting vulnerability scan for {scan_target}...")
        vulnerabilities = await self.vuln_scanner.scan_vulnerabilities(scan_target)
        
        if target:
            if "vulnerabilities" not in self.results:
                self.results["vulnerabilities"] = {}
            self.results["vulnerabilities"][target] = vulnerabilities
        else:
            self.results["vulnerabilities"] = vulnerabilities
        
        self.logger.success(f"Found {len(vulnerabilities)} potential vulnerabilities")
    
    async def run_enhanced_recon_scan(self):
        """Run enhanced reconnaissance scan"""
        self.logger.info(f"Running enhanced reconnaissance on {self.domain}")
        
        try:
            # Initialize enhanced recon module with session
            if not self.enhanced_recon:
                # Create aiohttp session for enhanced recon
                connector = aiohttp.TCPConnector(limit=100, limit_per_host=30)
                timeout = aiohttp.ClientTimeout(total=30)
                self.session = aiohttp.ClientSession(connector=connector, timeout=timeout)
                self.enhanced_recon = EnhancedRecon(self.domain, self.session)
            
            # Run enhanced reconnaissance
            recon_results = await self.enhanced_recon.run_enhanced_recon()
            
            # Store results
            self.results["enhanced_recon"] = recon_results
            
            # Print summary
            self.enhanced_recon.print_summary()
            
            self.logger.success("Enhanced reconnaissance completed successfully.")
        except Exception as e:
            self.logger.error(f"Enhanced reconnaissance failed: {e}")
            self.results["enhanced_recon"] = {}
    
    async def generate_report(self):
        """Generate the final report"""
        self.logger.info("Generating report...")
        await self.report_generator.generate_report(
            self.domain, 
            self.results, 
            self.output_format
        )
        self.logger.success("Report generated successfully!")


def main():
    """Main CLI entrypoint"""
    parser = argparse.ArgumentParser(
        description="BlackWidow - Modular Bug Bounty Hunting Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py --domain example.com --scan all
  python main.py --domain target.com --scan subdomains --output markdown
  python main.py --domain bountytarget.net --scan vuln
  python main.py --domain example.com --scope scope.txt --scan all
  python main.py --domain api.example.com --scope hackerone_scope.json --scan tech
  python main.py --domain example.com --plugins --scan all
  python main.py --domain example.com --no-cache --scan all
  python main.py --domain example.com --clear-cache

Copyright © 2025 Meigoku Works. All rights reserved.
Contact: contact@meigoku.works
        """
    )
    
    parser.add_argument(
        "--domain", 
        required=True, 
        help="Target domain to scan"
    )
    
    parser.add_argument(
        "--scope",
        help="Scope file (.txt or .json) for target validation"
    )
    
    parser.add_argument(
        "--scan", 
        choices=["all", "subdomains", "ports", "tech", "vuln", "recon"],
        default="all",
        help="Type of scan to perform (default: all)"
    )
    
    parser.add_argument(
        "--output", 
        choices=["json", "markdown"],
        default="json",
        help="Output format (default: json)"
    )
    
    parser.add_argument(
        "--verbose", 
        action="store_true",
        help="Enable verbose output"
    )
    
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Disable caching and force fresh scan"
    )
    
    parser.add_argument(
        "--plugins",
        action="store_true",
        help="Enable plugin execution"
    )
    
    parser.add_argument(
        "--clear-cache",
        action="store_true",
        help="Clear cache for target domain"
    )
    
    args = parser.parse_args()
    
    # Initialize BlackWidow
    blackwidow = BlackWidow(args.domain, args.output, args.scope, args.no_cache)
    
    # Set log level
    if args.verbose:
        blackwidow.logger.set_level("DEBUG")
    
    # Handle cache clearing
    if args.clear_cache:
        asyncio.run(blackwidow.cache_manager.clear_cache(args.domain))
        print(f"Cache cleared for {args.domain}")
        sys.exit(0)
    
    # Run the scan
    try:
        asyncio.run(blackwidow.run_scan(args.scan))
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n[!] Error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main() 