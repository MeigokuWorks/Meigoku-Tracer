"""
Plugin system for BlackWidow
Handles dynamic loading and execution of plugins
"""

import importlib
import inspect
import asyncio
from pathlib import Path
from typing import Dict, List, Any, Optional, Callable
import aiohttp

from utils.logger import Logger


class PluginManager:
    """Manage BlackWidow plugins"""
    
    def __init__(self):
        self.logger = Logger()
        self.plugins_dir = Path("plugins")
        self.plugins_dir.mkdir(exist_ok=True)
        self.loaded_plugins: Dict[str, Any] = {}
        self.plugin_results: Dict[str, Any] = {}
    
    async def load_plugins(self) -> List[str]:
        """Load all available plugins"""
        loaded_plugins = []
        
        try:
            # Create __init__.py if it doesn't exist
            init_file = self.plugins_dir / "__init__.py"
            if not init_file.exists():
                init_file.touch()
            
            # Load all Python files in plugins directory
            for plugin_file in self.plugins_dir.glob("*.py"):
                if plugin_file.name == "__init__.py":
                    continue
                
                plugin_name = plugin_file.stem
                try:
                    # Import plugin module
                    spec = importlib.util.spec_from_file_location(
                        f"plugins.{plugin_name}", 
                        plugin_file
                    )
                    module = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(module)
                    
                    # Check if module has required attributes
                    if hasattr(module, 'PLUGIN_NAME') and hasattr(module, 'PLUGIN_DESCRIPTION'):
                        self.loaded_plugins[plugin_name] = module
                        loaded_plugins.append(plugin_name)
                        self.logger.debug(f"Loaded plugin: {plugin_name}")
                    
                except Exception as e:
                    self.logger.debug(f"Failed to load plugin {plugin_name}: {e}")
            
            self.logger.success(f"Loaded {len(loaded_plugins)} plugins")
            return loaded_plugins
            
        except Exception as e:
            self.logger.error(f"Error loading plugins: {e}")
            return []
    
    async def run_plugin(self, plugin_name: str, context: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Run a specific plugin with given context"""
        if plugin_name not in self.loaded_plugins:
            self.logger.error(f"Plugin '{plugin_name}' not found")
            return None
        
        try:
            plugin_module = self.loaded_plugins[plugin_name]
            
            # Check if plugin has run function
            if not hasattr(plugin_module, 'run'):
                self.logger.error(f"Plugin '{plugin_name}' missing 'run' function")
                return None
            
            self.logger.info(f"Running plugin: {plugin_name}")
            
            # Run plugin
            if asyncio.iscoroutinefunction(plugin_module.run):
                result = await plugin_module.run(context)
            else:
                result = plugin_module.run(context)
            
            # Store result
            self.plugin_results[plugin_name] = result
            
            self.logger.success(f"Plugin '{plugin_name}' completed")
            return result
            
        except Exception as e:
            self.logger.error(f"Error running plugin '{plugin_name}': {e}")
            return None
    
    async def run_all_plugins(self, context: Dict[str, Any]) -> Dict[str, Any]:
        """Run all loaded plugins"""
        results = {}
        
        for plugin_name in self.loaded_plugins:
            result = await self.run_plugin(plugin_name, context)
            if result:
                results[plugin_name] = result
        
        return results
    
    def get_plugin_info(self, plugin_name: str) -> Optional[Dict[str, str]]:
        """Get information about a plugin"""
        if plugin_name not in self.loaded_plugins:
            return None
        
        plugin_module = self.loaded_plugins[plugin_name]
        
        return {
            "name": getattr(plugin_module, 'PLUGIN_NAME', plugin_name),
            "description": getattr(plugin_module, 'PLUGIN_DESCRIPTION', 'No description'),
            "version": getattr(plugin_module, 'PLUGIN_VERSION', '1.0'),
            "author": getattr(plugin_module, 'PLUGIN_AUTHOR', 'Unknown')
        }
    
    def list_plugins(self) -> List[Dict[str, str]]:
        """List all loaded plugins with their information"""
        plugins_info = []
        
        for plugin_name in self.loaded_plugins:
            info = self.get_plugin_info(plugin_name)
            if info:
                plugins_info.append(info)
        
        return plugins_info
    
    def get_plugin_results(self, plugin_name: str) -> Optional[Any]:
        """Get results from a specific plugin"""
        return self.plugin_results.get(plugin_name)
    
    def get_all_plugin_results(self) -> Dict[str, Any]:
        """Get results from all plugins"""
        return self.plugin_results.copy()
    
    async def create_sample_plugin(self, plugin_name: str) -> bool:
        """Create a sample plugin file"""
        try:
            sample_plugin = f'''"""
Sample plugin for BlackWidow
Plugin: {plugin_name}
"""

import aiohttp
from typing import Dict, Any

# Plugin metadata
PLUGIN_NAME = "{plugin_name}"
PLUGIN_DESCRIPTION = "Sample plugin for {plugin_name}"
PLUGIN_VERSION = "1.0"
PLUGIN_AUTHOR = "BlackWidow"

async def run(context: Dict[str, Any]) -> Dict[str, Any]:
    """
    Main plugin function
    
    Args:
        context: Dictionary containing scan context
            - domain: Target domain
            - subdomains: List of discovered subdomains
            - session: aiohttp session for requests
            - results: Current scan results
    
    Returns:
        Dict containing plugin results
    """
    domain = context.get("domain", "")
    subdomains = context.get("subdomains", [])
    session = context.get("session")
    
    results = {{
        "plugin_name": PLUGIN_NAME,
        "findings": [],
        "status": "completed"
    }}
    
    # Your plugin logic here
    # Example: Check for specific vulnerabilities
    
    return results
'''
            
            plugin_file = self.plugins_dir / f"{plugin_name}.py"
            
            with open(plugin_file, 'w') as f:
                f.write(sample_plugin)
            
            self.logger.success(f"Created sample plugin: {plugin_file}")
            return True
            
        except Exception as e:
            self.logger.error(f"Error creating sample plugin: {e}")
            return False
    
    def validate_plugin(self, plugin_name: str) -> tuple[bool, str]:
        """Validate a plugin has required components"""
        if plugin_name not in self.loaded_plugins:
            return False, "Plugin not loaded"
        
        plugin_module = self.loaded_plugins[plugin_name]
        
        # Check required attributes
        required_attrs = ['PLUGIN_NAME', 'PLUGIN_DESCRIPTION', 'run']
        missing_attrs = []
        
        for attr in required_attrs:
            if not hasattr(plugin_module, attr):
                missing_attrs.append(attr)
        
        if missing_attrs:
            return False, f"Missing required attributes: {', '.join(missing_attrs)}"
        
        # Check run function signature
        run_func = getattr(plugin_module, 'run')
        sig = inspect.signature(run_func)
        
        if 'context' not in sig.parameters:
            return False, "run() function must accept 'context' parameter"
        
        return True, "Plugin is valid"
    
    async def cleanup_plugins(self):
        """Clean up plugin resources"""
        for plugin_name, plugin_module in self.loaded_plugins.items():
            if hasattr(plugin_module, 'cleanup'):
                try:
                    if asyncio.iscoroutinefunction(plugin_module.cleanup):
                        await plugin_module.cleanup()
                    else:
                        plugin_module.cleanup()
                except Exception as e:
                    self.logger.debug(f"Error cleaning up plugin {plugin_name}: {e}")
        
        self.plugin_results.clear() 