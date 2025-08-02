"""
Logger utility for BlackWidow with colored output and progress bars
"""

import logging
from typing import Optional
from rich.console import Console
from rich.logging import RichHandler
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.panel import Panel
from rich.text import Text


class Logger:
    """Custom logger with rich formatting and colored output"""
    
    def __init__(self):
        self.console = Console()
        self.logger = logging.getLogger("BlackWidow")
        self.logger.setLevel(logging.INFO)
        
        # Remove existing handlers
        for handler in self.logger.handlers[:]:
            self.logger.removeHandler(handler)
        
        # Add rich handler
        rich_handler = RichHandler(
            console=self.console,
            show_time=True,
            show_path=False,
            markup=True
        )
        self.logger.addHandler(rich_handler)
        
        # Progress tracking
        self.progress = None
        self.current_task = None
    
    def set_level(self, level: str):
        """Set the logging level"""
        level_map = {
            "DEBUG": logging.DEBUG,
            "INFO": logging.INFO,
            "WARNING": logging.WARNING,
            "ERROR": logging.ERROR,
            "CRITICAL": logging.CRITICAL
        }
        self.logger.setLevel(level_map.get(level.upper(), logging.INFO))
    
    def info(self, message: str):
        """Log info message"""
        self.logger.info(f"[blue]ℹ[/blue] {message}")
    
    def success(self, message: str):
        """Log success message"""
        self.logger.info(f"[green]✓[/green] {message}")
    
    def warning(self, message: str):
        """Log warning message"""
        self.logger.warning(f"[yellow]⚠[/yellow] {message}")
    
    def error(self, message: str):
        """Log error message"""
        self.logger.error(f"[red]✗[/red] {message}")
    
    def debug(self, message: str):
        """Log debug message"""
        self.logger.debug(f"[cyan]🔍[/cyan] {message}")
    
    def start_progress(self, description: str, total: Optional[int] = None):
        """Start a progress bar"""
        if self.progress is None:
            self.progress = Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=self.console,
                transient=True
            )
            self.progress.start()
        
        if total:
            self.current_task = self.progress.add_task(description, total=total)
        else:
            self.current_task = self.progress.add_task(description, total=None)
    
    def update_progress(self, advance: int = 1):
        """Update progress bar"""
        if self.progress and self.current_task is not None:
            self.progress.advance(self.current_task, advance)
    
    def stop_progress(self):
        """Stop the progress bar"""
        if self.progress:
            self.progress.stop()
            self.progress = None
            self.current_task = None
    
    def print_banner(self):
        """Print the BlackWidow banner"""
        banner = Text()
        banner.append("╔══════════════════════════════════════════════════════════════╗\n", style="bold red")
        banner.append("║                    ", style="bold red")
        banner.append("BLACKWIDOW", style="bold white on red")
        banner.append(" - Bug Bounty Hunting Tool                    ║\n", style="bold red")
        banner.append("║                                                              ║\n", style="bold red")
        banner.append("║              Modular Reconnaissance & Vulnerability Scanner   ║\n", style="bold red")
        banner.append("║                                                              ║\n", style="bold red")
        banner.append("║                    © 2025 Meigoku Works                     ║\n", style="bold red")
        banner.append("║                   contact@meigoku.works                      ║\n", style="bold red")
        banner.append("╚══════════════════════════════════════════════════════════════╝", style="bold red")
        
        panel = Panel(banner, border_style="red")
        self.console.print(panel)
    
    def print_results(self, title: str, data: dict):
        """Print results in a formatted way"""
        if not data:
            self.warning(f"No {title.lower()} found")
            return
        
        self.console.print(f"\n[bold blue]{title}:[/bold blue]")
        for key, value in data.items():
            if isinstance(value, list):
                self.console.print(f"  [yellow]{key}:[/yellow] {len(value)} items")
                for item in value[:5]:  # Show first 5 items
                    self.console.print(f"    • {item}")
                if len(value) > 5:
                    self.console.print(f"    ... and {len(value) - 5} more")
            else:
                self.console.print(f"  [yellow]{key}:[/yellow] {value}") 