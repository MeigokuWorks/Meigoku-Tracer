"""
BlackWidow modules package
"""

from .subdomains import SubdomainFinder
from .portscan import PortScanner
from .techdetect import TechDetector
from .vulnscan import VulnerabilityScanner
from .report import ReportGenerator
from .scope_parser import ScopeParser

__all__ = [
    'SubdomainFinder',
    'PortScanner', 
    'TechDetector',
    'VulnerabilityScanner',
    'ReportGenerator',
    'ScopeParser'
] 