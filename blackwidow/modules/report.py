"""
Report generation module for BlackWidow
Exports scan results to JSON and Markdown formats
"""

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any
import asyncio

from utils.logger import Logger
from utils.helpers import safe_filename


class ReportGenerator:
    """Generate reports in various formats"""
    
    def __init__(self):
        self.logger = Logger()
        self.reports_dir = Path("reports")
        self.reports_dir.mkdir(exist_ok=True)
    
    async def generate_report(self, domain: str, results: Dict[str, Any], output_format: str = "json"):
        """Generate report in specified format"""
        self.logger.info(f"Generating {output_format} report for {domain}")
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_domain = safe_filename(domain)
        
        if output_format == "json":
            await self.generate_json_report(domain, results, timestamp, safe_domain)
        elif output_format == "markdown":
            await self.generate_markdown_report(domain, results, timestamp, safe_domain)
        else:
            self.logger.error(f"Unsupported output format: {output_format}")
    
    async def generate_json_report(self, domain: str, results: Dict[str, Any], timestamp: str, safe_domain: str):
        """Generate JSON report"""
        report_data = {
            "scan_info": {
                "domain": domain,
                "timestamp": timestamp,
                "scanner": "BlackWidow",
                "version": "1.0"
            },
            "results": results
        }
        
        filename = f"blackwidow_{safe_domain}_{timestamp}.json"
        filepath = self.reports_dir / filename
        
        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(report_data, f, indent=2, ensure_ascii=False)
            
            self.logger.success(f"JSON report saved: {filepath}")
        except Exception as e:
            self.logger.error(f"Error saving JSON report: {e}")
    
    async def generate_markdown_report(self, domain: str, results: Dict[str, Any], timestamp: str, safe_domain: str):
        """Generate Markdown report"""
        filename = f"blackwidow_{safe_domain}_{timestamp}.md"
        filepath = self.reports_dir / filename
        
        try:
            markdown_content = self.create_markdown_content(domain, results, timestamp)
            
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(markdown_content)
            
            self.logger.success(f"Markdown report saved: {filepath}")
        except Exception as e:
            self.logger.error(f"Error saving Markdown report: {e}")
    
    def create_markdown_content(self, domain: str, results: Dict[str, Any], timestamp: str) -> str:
        """Create Markdown content for the report"""
        content = []
        
        # Header
        content.append("# BlackWidow Security Scan Report")
        content.append("")
        content.append(f"**Target Domain:** {domain}")
        content.append(f"**Scan Date:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        content.append(f"**Scanner:** BlackWidow v1.0")
        content.append("")
        content.append("---")
        content.append("")
        
        # Executive Summary
        content.append("## Executive Summary")
        content.append("")
        
        # Count findings
        total_subdomains = len(results.get("subdomains", []))
        total_ports = len(results.get("ports", []))
        total_vulns = len(results.get("vulnerabilities", []))
        tech_stack = results.get("tech_stack", {})
        if isinstance(tech_stack, dict):
            tech_count = sum(len(techs) for techs in tech_stack.values())
        else:
            tech_count = 0
        
        content.append(f"- **Subdomains Discovered:** {total_subdomains}")
        content.append(f"- **Open Ports Found:** {total_ports}")
        content.append(f"- **Technologies Detected:** {tech_count}")
        content.append(f"- **Vulnerabilities Found:** {total_vulns}")
        content.append("")
        
        # Subdomains Section
        if results.get("subdomains"):
            content.append("## Subdomain Discovery")
            content.append("")
            content.append("### Discovered Subdomains")
            content.append("")
            for subdomain in results["subdomains"]:
                content.append(f"- `{subdomain}`")
            content.append("")
        
        # Port Scan Results
        if results.get("ports"):
            content.append("## Port Scan Results")
            content.append("")
            content.append("| Port | Service | SSL Certificate |")
            content.append("|------|---------|-----------------|")
            
            for port_info in results["ports"]:
                port = port_info.get("port", "")
                service = port_info.get("service", "unknown")
                ssl_cert = "Yes" if port_info.get("ssl_cert") else "No"
                content.append(f"| {port} | {service} | {ssl_cert} |")
            content.append("")
        
        # Technology Stack
        tech_stack = results.get("tech_stack", {})
        if tech_stack and isinstance(tech_stack, dict):
            content.append("## Technology Stack")
            content.append("")
            
            for tech_type, technologies in tech_stack.items():
                if technologies and isinstance(technologies, list):
                    content.append(f"### {tech_type.replace('_', ' ').title()}")
                    content.append("")
                    for tech in technologies:
                        content.append(f"- {tech}")
                    content.append("")
        
        # Vulnerability Results
        if results.get("vulnerabilities"):
            content.append("## Vulnerability Assessment")
            content.append("")
            
            # Categorize vulnerabilities by severity
            vuln_categories = {
                "Critical": [],
                "High": [],
                "Medium": [],
                "Low": []
            }
            
            for vuln in results["vulnerabilities"]:
                severity = vuln.get("severity", "medium").title()
                if severity in vuln_categories:
                    vuln_categories[severity].append(vuln)
            
            for severity, vulns in vuln_categories.items():
                if vulns:
                    content.append(f"### {severity} Severity")
                    content.append("")
                    
                    for vuln in vulns:
                        content.append(f"#### {vuln.get('type', 'Unknown').replace('_', ' ').title()}")
                        content.append("")
                        content.append(f"- **URL:** `{vuln.get('url', 'N/A')}`")
                        content.append(f"- **Description:** {vuln.get('description', 'N/A')}")
                        
                        if vuln.get('parameter'):
                            content.append(f"- **Parameter:** `{vuln['parameter']}`")
                        
                        if vuln.get('payload'):
                            content.append(f"- **Payload:** `{vuln['payload']}`")
                        
                        content.append("")
        
        # Recommendations
        content.append("## Security Recommendations")
        content.append("")
        
        if total_vulns > 0:
            content.append("### Immediate Actions Required")
            content.append("")
            content.append("1. **Review and fix all identified vulnerabilities**")
            content.append("2. **Implement proper input validation**")
            content.append("3. **Configure security headers**")
            content.append("4. **Remove or secure sensitive directories**")
            content.append("5. **Update outdated software components**")
            content.append("")
        
        content.append("### General Security Best Practices")
        content.append("")
        content.append("1. **Regular Security Audits:** Conduct periodic security assessments")
        content.append("2. **Input Validation:** Implement strict input validation on all user inputs")
        content.append("3. **Security Headers:** Configure proper security headers")
        content.append("4. **Access Control:** Implement proper access controls")
        content.append("5. **Monitoring:** Set up security monitoring and alerting")
        content.append("6. **Updates:** Keep all software components updated")
        content.append("")
        
        # Footer
        content.append("---")
        content.append("")
        content.append("*This report was generated by BlackWidow Security Scanner*")
        content.append(f"*Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}*")
        content.append("")
        content.append("---")
        content.append("")
        content.append("**Copyright © 2025 Meigoku Works. All rights reserved.**")
        content.append("**Contact: contact@meigoku.works**")
        content.append("")
        
        return "\n".join(content)
    
    async def generate_summary_report(self, domain: str, results: Dict[str, Any]) -> str:
        """Generate a brief summary of findings"""
        summary = []
        
        summary.append(f"## BlackWidow Scan Summary for {domain}")
        summary.append("")
        
        # Count findings
        subdomains = len(results.get("subdomains", []))
        ports = len(results.get("ports", []))
        vulns = len(results.get("vulnerabilities", []))
        
        summary.append(f"- **Subdomains:** {subdomains}")
        summary.append(f"- **Open Ports:** {ports}")
        summary.append(f"- **Vulnerabilities:** {vulns}")
        summary.append("")
        
        # Top findings
        if vulns > 0:
            summary.append("### Top Findings:")
            summary.append("")
            
            # Get top 5 vulnerabilities
            top_vulns = results.get("vulnerabilities", [])[:5]
            for i, vuln in enumerate(top_vulns, 1):
                summary.append(f"{i}. **{vuln.get('type', 'Unknown').title()}** - {vuln.get('description', 'N/A')}")
            summary.append("")
        
        return "\n".join(summary)
    
    def create_html_report(self, domain: str, results: Dict[str, Any], timestamp: str) -> str:
        """Create HTML report (optional)"""
        html_content = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>BlackWidow Security Report - {domain}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; }}
        .header {{ background-color: #f0f0f0; padding: 20px; border-radius: 5px; }}
        .section {{ margin: 20px 0; }}
        .vulnerability {{ background-color: #fff3cd; padding: 10px; margin: 10px 0; border-left: 4px solid #ffc107; }}
        .critical {{ border-left-color: #dc3545; }}
        .high {{ border-left-color: #fd7e14; }}
        .medium {{ border-left-color: #ffc107; }}
        .low {{ border-left-color: #28a745; }}
        table {{ border-collapse: collapse; width: 100%; }}
        th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
        th {{ background-color: #f2f2f2; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>BlackWidow Security Scan Report</h1>
        <p><strong>Target:</strong> {domain}</p>
        <p><strong>Date:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        <p><strong>Generated by:</strong> Meigoku Works</p>
    </div>
    
    <div class="section">
        <h2>Executive Summary</h2>
        <p>Scan completed with {len(results.get('vulnerabilities', []))} vulnerabilities found.</p>
    </div>
    
    <div class="section">
        <h2>Vulnerabilities</h2>
"""
        
        if results.get("vulnerabilities"):
            for vuln in results["vulnerabilities"]:
                severity = vuln.get("severity", "medium")
                html_content += f"""
        <div class="vulnerability {severity}">
            <h3>{vuln.get('type', 'Unknown').title()}</h3>
            <p><strong>Severity:</strong> {severity.title()}</p>
            <p><strong>Description:</strong> {vuln.get('description', 'N/A')}</p>
            <p><strong>URL:</strong> <code>{vuln.get('url', 'N/A')}</code></p>
        </div>
"""
        
        html_content += """
    </div>
    
    <div class="section">
        <h2>Report Information</h2>
        <p><strong>Generated by:</strong> BlackWidow Security Scanner</p>
        <p><strong>Copyright:</strong> © 2025 Meigoku Works. All rights reserved.</p>
        <p><strong>Contact:</strong> contact@meigoku.works</p>
    </div>
</body>
</html>
"""
        
        return html_content
    
    async def save_html_report(self, domain: str, results: Dict[str, Any], timestamp: str, safe_domain: str):
        """Save HTML report"""
        html_content = self.create_html_report(domain, results, timestamp)
        filename = f"blackwidow_{safe_domain}_{timestamp}.html"
        filepath = self.reports_dir / filename
        
        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(html_content)
            
            self.logger.success(f"HTML report saved: {filepath}")
        except Exception as e:
            self.logger.error(f"Error saving HTML report: {e}")
    
    def get_report_statistics(self, results: Dict[str, Any]) -> Dict[str, int]:
        """Get statistics from scan results"""
        stats = {
            "subdomains": len(results.get("subdomains", [])),
            "open_ports": len(results.get("ports", [])),
            "vulnerabilities": len(results.get("vulnerabilities", [])),
            "technologies": sum(len(techs) for techs in results.get("tech_stack", {}).values())
        }
        
        # Categorize vulnerabilities by severity
        vuln_stats = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for vuln in results.get("vulnerabilities", []):
            severity = vuln.get("severity", "medium")
            if severity in vuln_stats:
                vuln_stats[severity] += 1
        
        stats.update(vuln_stats)
        return stats 