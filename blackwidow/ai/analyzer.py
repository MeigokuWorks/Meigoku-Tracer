"""
BlackWidow AI Analyzer Module
Intelligent analysis of reconnaissance findings for bug bounty hunting
"""

import re
import os
from typing import Dict, List, Any, Optional
from datetime import datetime
import json

# Configuration
USE_AI = os.getenv("BLACKWIDOW_USE_AI", "false").lower() == "true"
AI_MODEL = os.getenv("BLACKWIDOW_AI_MODEL", "gpt-4")  # or "llama", "claude"


class ReconAnalyzer:
    """
    AI-powered reconnaissance analyzer for BlackWidow
    
    Analyzes findings and provides intelligent insights for bug bounty hunting
    while strictly following compliance rules (no active scanning/attacks)
    """
    
    def __init__(self):
        self.priority_keywords = [
            "admin", "dev", "staging", "test", "beta", "internal", "private",
            "api", "mobile", "app", "dashboard", "portal", "console", "manage",
            "backup", "old", "legacy", "v1", "v2", "v3", "alpha", "gamma"
        ]
        
        self.vulnerable_tech_patterns = {
            "php": {
                "versions": ["5.3", "5.4", "5.5", "5.6", "7.0", "7.1"],
                "vulnerabilities": [
                    "PHP 5.3-5.6: Multiple RCE vulnerabilities",
                    "PHP 7.0-7.1: Outdated with known CVEs",
                    "Consider testing for file upload vulnerabilities"
                ]
            },
            "apache": {
                "versions": ["2.2", "2.4.7", "2.4.8", "2.4.9"],
                "vulnerabilities": [
                    "Apache 2.2.x: End of life, multiple CVEs",
                    "Apache 2.4.7-2.4.9: Known vulnerabilities",
                    "Check for directory traversal and misconfigurations"
                ]
            },
            "nginx": {
                "versions": ["1.10", "1.11", "1.12", "1.13"],
                "vulnerabilities": [
                    "Older nginx versions may have path traversal issues",
                    "Check for misconfigured proxy_pass directives",
                    "Look for exposed internal endpoints"
                ]
            },
            "wordpress": {
                "versions": ["4.0", "4.1", "4.2", "4.3", "4.4", "4.5"],
                "vulnerabilities": [
                    "WordPress < 4.7: Multiple critical vulnerabilities",
                    "Check for exposed wp-config.php files",
                    "Look for outdated plugins and themes"
                ]
            }
        }
        
        self.interesting_ports = {
            21: "FTP - Check for anonymous access",
            22: "SSH - Look for default credentials",
            23: "Telnet - Insecure protocol",
            25: "SMTP - Check for open relay",
            53: "DNS - Zone transfer attempts",
            80: "HTTP - Standard web traffic",
            443: "HTTPS - Encrypted web traffic",
            8080: "Alternative HTTP - Often admin panels",
            8443: "Alternative HTTPS - Management interfaces",
            3306: "MySQL - Database access",
            5432: "PostgreSQL - Database access",
            6379: "Redis - In-memory database",
            27017: "MongoDB - NoSQL database",
            9200: "Elasticsearch - Search engine",
            11211: "Memcached - Cache server"
        }
        
        self.parameter_patterns = {
            "id": ["SQL injection", "IDOR", "Path traversal"],
            "q": ["XSS", "SQL injection", "Open redirect"],
            "search": ["XSS", "SQL injection", "Information disclosure"],
            "callback": ["JSONP", "XSS", "CSRF"],
            "redirect": ["Open redirect", "SSRF"],
            "url": ["SSRF", "Open redirect", "XSS"],
            "file": ["Path traversal", "File inclusion", "File upload"],
            "path": ["Path traversal", "Directory traversal"],
            "include": ["File inclusion", "Path traversal"],
            "page": ["Path traversal", "File inclusion"],
            "lang": ["File inclusion", "Path traversal"],
            "doc": ["Path traversal", "File inclusion"],
            "folder": ["Path traversal", "Directory listing"],
            "dir": ["Path traversal", "Directory listing"],
            "download": ["Path traversal", "File download"],
            "upload": ["File upload", "File inclusion"],
            "image": ["File upload", "Path traversal"],
            "avatar": ["File upload", "Path traversal"],
            "logo": ["File upload", "Path traversal"],
            "banner": ["File upload", "Path traversal"]
        }
        
        self.header_security_checks = {
            "X-Powered-By": "Technology disclosure - may reveal version info",
            "Server": "Server technology disclosure",
            "X-AspNet-Version": "ASP.NET version disclosure",
            "X-AspNetMvc-Version": "ASP.NET MVC version disclosure",
            "X-Runtime": "Ruby on Rails version disclosure",
            "X-Version": "Custom version disclosure",
            "X-Frame-Options": "Missing may indicate clickjacking vulnerability",
            "X-Content-Type-Options": "Missing may allow MIME confusion",
            "X-XSS-Protection": "Missing XSS protection header",
            "Strict-Transport-Security": "Missing HSTS header",
            "Content-Security-Policy": "Missing CSP header"
        }

    def analyze_findings(self, findings: Dict[str, Any]) -> Dict[str, List[str]]:
        """
        Analyze reconnaissance findings and provide intelligent insights
        
        Args:
            findings: Dictionary containing reconnaissance results
                - subdomains: List of discovered subdomains
                - technologies: List of detected technologies
                - headers: Dictionary of HTTP headers
                - params: List of discovered parameters
                - ports: List of open ports
                - vulnerabilities: List of found vulnerabilities
                
        Returns:
            Dictionary containing:
                - priority_targets: High-value targets for manual testing
                - vuln_hints: Potential vulnerability indicators
                - recommendations: Suggested manual testing approaches
                - compliance_notes: Important compliance reminders
                
        Note: This function provides suggestions only - no active scanning
        """
        
        if USE_AI:
            return self._analyze_with_ai(findings)
        else:
            return self._analyze_with_rules(findings)
    
    def _analyze_with_rules(self, findings: Dict[str, Any]) -> Dict[str, List[str]]:
        """Rule-based analysis using static patterns and heuristics"""
        
        results = {
            "priority_targets": [],
            "vuln_hints": [],
            "recommendations": [],
            "compliance_notes": []
        }
        
        # Analyze subdomains
        if "subdomains" in findings:
            results["priority_targets"].extend(
                self._analyze_subdomains(findings["subdomains"])
            )
        
        # Analyze technologies
        if "technologies" in findings:
            tech_insights = self._analyze_technologies(findings["technologies"])
            results["vuln_hints"].extend(tech_insights["vulnerabilities"])
            results["recommendations"].extend(tech_insights["recommendations"])
        
        # Analyze headers
        if "headers" in findings:
            header_insights = self._analyze_headers(findings["headers"])
            results["vuln_hints"].extend(header_insights["vulnerabilities"])
            results["recommendations"].extend(header_insights["recommendations"])
        
        # Analyze parameters
        if "params" in findings:
            param_insights = self._analyze_parameters(findings["params"])
            results["vuln_hints"].extend(param_insights["vulnerabilities"])
            results["recommendations"].extend(param_insights["recommendations"])
        
        # Analyze ports
        if "ports" in findings:
            port_insights = self._analyze_ports(findings["ports"])
            results["vuln_hints"].extend(port_insights["vulnerabilities"])
            results["recommendations"].extend(port_insights["recommendations"])
        
        # Add compliance notes
        results["compliance_notes"] = [
            "⚠️  REMEMBER: Only perform manual testing within scope",
            "⚠️  Do not use automated tools for active exploitation",
            "⚠️  Respect rate limits and terms of service",
            "⚠️  Report findings through proper channels only",
            "⚠️  Do not access or modify any data without authorization"
        ]
        
        return results
    
    def _analyze_subdomains(self, subdomains: List[str]) -> List[str]:
        """Analyze subdomains for priority targets"""
        priority_targets = []
        
        for subdomain in subdomains:
            subdomain_lower = subdomain.lower()
            
            # Check for priority keywords
            for keyword in self.priority_keywords:
                if keyword in subdomain_lower:
                    priority_targets.append(subdomain)
                    break
            
            # Check for common patterns
            if re.search(r'admin|manage|console|portal', subdomain_lower):
                priority_targets.append(subdomain)
            elif re.search(r'dev|staging|test|beta', subdomain_lower):
                priority_targets.append(subdomain)
            elif re.search(r'api|mobile|app', subdomain_lower):
                priority_targets.append(subdomain)
            elif re.search(r'backup|old|legacy|v[0-9]', subdomain_lower):
                priority_targets.append(subdomain)
        
        return list(set(priority_targets))  # Remove duplicates
    
    def _analyze_technologies(self, technologies: List[str]) -> Dict[str, List[str]]:
        """Analyze technologies for vulnerabilities"""
        vulnerabilities = []
        recommendations = []
        
        for tech in technologies:
            tech_lower = tech.lower()
            
            # Check for outdated technologies
            for tech_name, patterns in self.vulnerable_tech_patterns.items():
                if tech_name in tech_lower:
                    for version in patterns["versions"]:
                        if version in tech_lower:
                            vulnerabilities.extend(patterns["vulnerabilities"])
                            recommendations.append(
                                f"Manually test {tech} for known vulnerabilities"
                            )
                            break
        
        return {
            "vulnerabilities": vulnerabilities,
            "recommendations": recommendations
        }
    
    def _analyze_headers(self, headers: Dict[str, str]) -> Dict[str, List[str]]:
        """Analyze HTTP headers for security issues"""
        vulnerabilities = []
        recommendations = []
        
        for header_name, header_value in headers.items():
            header_lower = header_name.lower()
            
            # Check for information disclosure
            if header_lower in self.header_security_checks:
                vulnerabilities.append(
                    f"{header_name}: {self.header_security_checks[header_lower]}"
                )
                recommendations.append(
                    f"Check if {header_name} reveals sensitive information"
                )
            
            # Check for missing security headers
            if header_lower in ["x-frame-options", "x-content-type-options", 
                               "x-xss-protection", "strict-transport-security"]:
                if not header_value or header_value.lower() == "none":
                    vulnerabilities.append(f"Missing or misconfigured {header_name}")
                    recommendations.append(f"Verify {header_name} configuration")
        
        return {
            "vulnerabilities": vulnerabilities,
            "recommendations": recommendations
        }
    
    def _analyze_parameters(self, params: List[str]) -> Dict[str, List[str]]:
        """Analyze parameters for potential vulnerabilities"""
        vulnerabilities = []
        recommendations = []
        
        for param in params:
            param_lower = param.lower()
            
            # Check for dangerous parameters
            for pattern, vuln_types in self.parameter_patterns.items():
                if pattern in param_lower:
                    vulnerabilities.append(
                        f"Parameter '{param}' may be vulnerable to: {', '.join(vuln_types)}"
                    )
                    recommendations.append(
                        f"Manually test parameter '{param}' for {', '.join(vuln_types)}"
                    )
                    break
        
        return {
            "vulnerabilities": vulnerabilities,
            "recommendations": recommendations
        }
    
    def _analyze_ports(self, ports: List[int]) -> Dict[str, List[str]]:
        """Analyze open ports for potential issues"""
        vulnerabilities = []
        recommendations = []
        
        for port in ports:
            if port in self.interesting_ports:
                vulnerabilities.append(
                    f"Port {port}: {self.interesting_ports[port]}"
                )
                recommendations.append(
                    f"Manually investigate port {port} for potential misconfigurations"
                )
        
        return {
            "vulnerabilities": vulnerabilities,
            "recommendations": recommendations
        }
    
    def _analyze_with_ai(self, findings: Dict[str, Any]) -> Dict[str, List[str]]:
        """
        AI-powered analysis (placeholder for future LLM integration)
        
        This method can be extended to use OpenAI, Claude, or local LLMs
        """
        # For now, fall back to rule-based analysis
        # TODO: Implement AI integration with proper prompts
        return self._analyze_with_rules(findings)
    
    def generate_ai_prompt(self, findings: Dict[str, Any]) -> str:
        """
        Generate a prompt for AI analysis (for future LLM integration)
        """
        prompt = f"""
You are a cybersecurity expert analyzing reconnaissance findings for bug bounty hunting.

FINDINGS:
{json.dumps(findings, indent=2)}

TASK:
Analyze these findings and provide:
1. Priority targets for manual testing
2. Potential vulnerability indicators
3. Recommended manual testing approaches
4. Compliance reminders

RULES:
- Do NOT suggest automated attacks
- Do NOT recommend tools that perform active exploitation
- Only suggest manual testing within scope
- Focus on passive reconnaissance insights
- Respect rate limits and terms of service

Provide your analysis in JSON format with these keys:
- priority_targets: List of high-value targets
- vuln_hints: List of potential vulnerability indicators
- recommendations: List of manual testing suggestions
- compliance_notes: List of important compliance reminders
"""
        return prompt
    
    def export_analysis(self, findings: Dict[str, Any], output_file: str = None) -> str:
        """
        Export analysis results to a file
        
        Args:
            findings: Reconnaissance findings
            output_file: Output file path (optional)
            
        Returns:
            Path to exported file
        """
        analysis = self.analyze_findings(findings)
        
        if not output_file:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = f"analysis_{timestamp}.json"
        
        with open(output_file, 'w') as f:
            json.dump({
                "timestamp": datetime.now().isoformat(),
                "findings": findings,
                "analysis": analysis,
                "compliance": {
                    "ai_enabled": USE_AI,
                    "ai_model": AI_MODEL if USE_AI else "rule-based",
                    "analysis_type": "passive_suggestions_only"
                }
            }, f, indent=2)
        
        return output_file


# Convenience function for easy import
def analyze_findings(findings: Dict[str, Any]) -> Dict[str, List[str]]:
    """
    Analyze reconnaissance findings and provide intelligent insights
    
    Args:
        findings: Dictionary containing reconnaissance results
        
    Returns:
        Dictionary with analysis results
        
    Example:
        findings = {
            "subdomains": ["admin.target.com", "dev.target.com"],
            "technologies": ["PHP 5.3", "Apache 2.2.8"],
            "headers": {"Server": "nginx", "X-Powered-By": "PHP/5.3"},
            "params": ["search", "q", "id"],
            "ports": [80, 443, 8080]
        }
        
        insights = analyze_findings(findings)
    """
    analyzer = ReconAnalyzer()
    return analyzer.analyze_findings(findings)


if __name__ == "__main__":
    # Example usage
    test_findings = {
        "subdomains": ["admin.target.com", "dev.target.com", "api.target.com"],
        "technologies": ["PHP 5.3", "Apache 2.2.8"],
        "headers": {"Server": "nginx", "X-Powered-By": "PHP/5.3"},
        "params": ["search", "q", "id"],
        "ports": [80, 443, 8080]
    }
    
    analyzer = ReconAnalyzer()
    results = analyzer.analyze_findings(test_findings)
    
    print("=== BLACKWIDOW AI ANALYZER RESULTS ===")
    for key, values in results.items():
        print(f"\n== {key.upper()} ==")
        for value in values:
            print(f"• {value}") 