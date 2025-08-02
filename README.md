# BlackWidow 🕷️

**Modular Bug Bounty Hunting Tool**

BlackWidow is a comprehensive security reconnaissance and vulnerability scanning tool designed for bug bounty hunters and security researchers. It performs passive and active reconnaissance, technology detection, and vulnerability assessment in a modular, extensible architecture.

**Copyright © 2025 Meigoku Works. All rights reserved.**  
**Contact: contact@meigoku.works**

## Features

### 🔍 Reconnaissance
- **Subdomain Discovery**: Passive enumeration using multiple sources (crt.sh, ThreatCrowd, etc.)
- **DNS Brute Force**: Active subdomain enumeration with common wordlists
- **Certificate Transparency**: Search SSL certificates for subdomains
- **DNS Zone Transfer**: Attempt zone transfers (when possible)

### 🔌 Port Scanning
- **Async Port Scanning**: Fast concurrent port scanning
- **Service Detection**: Identify services running on open ports
- **SSL Certificate Analysis**: Check SSL certificates for HTTPS ports
- **Nmap Integration**: Detailed service version detection

### 🛠️ Technology Detection
- **Header Analysis**: Detect technologies from HTTP headers
- **HTML Content Analysis**: Parse HTML for technology signatures
- **BuiltWith Integration**: Query BuiltWith API for technology stack
- **WAF Detection**: Identify Web Application Firewalls

### 🚨 Vulnerability Scanning
- **Open Directory Detection**: Find accessible sensitive directories
- **XSS Testing**: Check for reflected XSS vulnerabilities
- **SQL Injection Testing**: Basic SQL injection detection
- **Information Disclosure**: Check for sensitive files
- **Security Headers**: Verify security header configuration

### 📊 Reporting
- **JSON Reports**: Structured data export
- **Markdown Reports**: Human-readable reports with recommendations
- **HTML Reports**: Web-friendly report format
- **Statistics**: Detailed scan statistics and metrics

## Installation

### Prerequisites
- Python 3.10 or higher
- Nmap (for detailed port scanning)

### Install Dependencies

```bash
# Clone the repository
git clone https://github.com/yourusername/blackwidow.git
cd blackwidow

# Install Python dependencies
pip install -r requirements.txt

# Install Nmap (if not already installed)
# Ubuntu/Debian:
sudo apt-get install nmap

# macOS:
brew install nmap

# Windows:
# Download from https://nmap.org/download.html
```

## Usage

### Basic Usage

```bash
# Run comprehensive scan
python blackwidow/main.py --domain example.com --scan all

# Run specific scan types
python blackwidow/main.py --domain target.com --scan subdomains
python blackwidow/main.py --domain target.com --scan ports
python blackwidow/main.py --domain target.com --scan tech
python blackwidow/main.py --domain target.com --scan vuln

# Generate different report formats
python blackwidow/main.py --domain example.com --scan all --output markdown
python blackwidow/main.py --domain example.com --scan all --output json

# Enable verbose output
python blackwidow/main.py --domain example.com --scan all --verbose
```

### Command Line Options

| Option | Description | Default |
|--------|-------------|---------|
| `--domain` | Target domain to scan | Required |
| `--scan` | Scan type: all, subdomains, ports, tech, vuln | all |
| `--output` | Report format: json, markdown | json |
| `--verbose` | Enable verbose output | False |

### Scan Types

- **all**: Comprehensive scan (subdomains → ports → tech → vuln)
- **subdomains**: Only subdomain discovery
- **ports**: Only port scanning
- **tech**: Only technology detection
- **vuln**: Only vulnerability scanning

## Architecture

```
blackwidow/
├── main.py               # CLI entrypoint
├── modules/
│   ├── subdomains.py     # Subdomain discovery
│   ├── portscan.py       # Port scanning
│   ├── techdetect.py     # Technology detection
│   ├── vulnscan.py       # Vulnerability scanning
│   └── report.py         # Report generation
└── utils/
    ├── logger.py         # Logging utilities
    └── helpers.py        # Shared functions
```

## Example Output

### Subdomain Discovery
```
[INFO] Starting subdomain discovery for example.com
[INFO] Performing passive enumeration...
[INFO] Performing subdomain brute force...
[SUCCESS] Found 15 valid subdomains
```

### Port Scanning
```
[INFO] Starting port scan for example.com
[INFO] Scanning 23 ports on 93.184.216.34
[SUCCESS] Found 3 open ports
```

### Technology Detection
```
[INFO] Starting technology detection for example.com
[INFO] Analyzing HTTP headers...
[INFO] Analyzing HTML content...
[SUCCESS] Detected 8 technologies
```

### Vulnerability Scanning
```
[INFO] Starting vulnerability scan for example.com
[INFO] Checking for open directories...
[INFO] Checking for reflected parameters...
[SUCCESS] Found 2 potential vulnerabilities
```

## Reports

Reports are automatically generated in the `reports/` directory with timestamps:

- `blackwidow_example_com_20231201_143022.json`
- `blackwidow_example_com_20231201_143022.md`

### Sample Markdown Report Structure

```markdown
# BlackWidow Security Scan Report

**Target Domain:** example.com
**Scan Date:** 2023-12-01 14:30:22
**Scanner:** BlackWidow v1.0

## Executive Summary

- **Subdomains Discovered:** 15
- **Open Ports Found:** 3
- **Technologies Detected:** 8
- **Vulnerabilities Found:** 2

## Subdomain Discovery

### Discovered Subdomains
- `www.example.com`
- `mail.example.com`
- `admin.example.com`
...

## Vulnerability Assessment

### High Severity
#### Open Directory
- **URL:** `https://example.com/admin/`
- **Description:** Admin directory accessible
```

## Configuration

### BuiltWith API (Optional)

For enhanced technology detection, you can configure the BuiltWith API:

1. Get a free API key from [BuiltWith](https://builtwith.com/api)
2. Update the API key in `modules/techdetect.py`

### Custom Wordlists

You can add custom subdomain wordlists in the `wordlists/` directory and update the path in `modules/subdomains.py`.

## Security Considerations

⚠️ **Important**: This tool is for authorized security testing only.

- Only scan domains you own or have explicit permission to test
- Respect rate limits and be mindful of target systems
- Follow responsible disclosure practices
- Comply with applicable laws and regulations

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

**Copyright © 2025 Meigoku Works. All rights reserved.**  
**Contact: contact@meigoku.works**

## Disclaimer

This tool is provided for educational and authorized security testing purposes only. The authors are not responsible for any misuse of this tool. Always ensure you have proper authorization before scanning any target.

## Support

- **Issues**: Report bugs and feature requests on GitHub
- **Discussions**: Join the community discussions
- **Documentation**: Check the wiki for detailed guides

---

**Happy Hunting! 🕷️** 