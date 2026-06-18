import os
import math
import re
from pathlib import Path
from typing import Dict, Any, Callable
from config.settings import settings

class ToolExecutor:
    def __init__(self) -> None:
        self.allowed_tools = set(settings.allowed_tools)
        self.workspace_root = Path(settings.workspace_root).resolve()
        
        # Safe math setup
        self.safe_math_names = {
            k: v for k, v in math.__dict__.items() if not k.startswith("__")
        }
        self.safe_math_names.update({"abs": abs, "round": round, "pow": pow})
        
        # Map tool names to methods
        self.tools: Dict[str, Callable[..., str]] = {
            "calculator": self.safe_calculator,
            "read_workspace_file": self.safe_read_workspace_file,
            "fetch_weather": self.mock_fetch_weather
        }

    def is_safe_command(self, cmd_arg: str) -> bool:
        """Check if a string argument is safe from shell command injection.
        
        Blocks command chaining characters.
        """
        dangerous_chars = [";", "&&", "||", "|", "`", "$(", ")", ">", "<", "\n"]
        return not any(char in cmd_arg for char in dangerous_chars)

    def execute(self, tool_name: str, args: Dict[str, Any]) -> str:
        """Execute a tool safely if it is allowed and arguments are sanitized.
        
        Args:
            tool_name: The name of the tool to execute.
            args: The arguments passed to the tool.
            
        Returns:
            The tool output as a string.
        """
        if tool_name not in self.allowed_tools:
            return f"Error: Tool '{tool_name}' is not authorized by the security policy."

        tool_func = self.tools.get(tool_name)
        if not tool_func:
            return f"Error: Tool '{tool_name}' is recognized but not implemented."

        # Verify arguments to prevent command injections
        for arg_val in args.values():
            if isinstance(arg_val, str) and not self.is_safe_command(arg_val):
                return f"Error: Argument contains invalid shell execution characters."

        try:
            return tool_func(**args)
        except Exception as e:
            return f"Error executing tool '{tool_name}': {str(e)}"

    def safe_calculator(self, expression: str) -> str:
        """Safely evaluate math expressions without exposing dangerous Python built-ins.
        
        Args:
            expression: Math expression, e.g. "sqrt(16) * 2 + 5"
            
        Returns:
            String representing the calculation result.
        """
        # Strip all whitespaces
        expr = expression.replace(" ", "")
        
        # Regex check: only allow numbers, mathematical symbols, and letters representing math functions
        if not re.match(r"^[0-9+\-*/().,a-zA-Z]+$", expr):
            return "Error: Expression contains illegal characters."

        # Extract words (potential variable or function names)
        words = re.findall(r"[a-zA-Z_]+", expr)
        for word in words:
            if word not in self.safe_math_names:
                return f"Error: Operation/symbol '{word}' is not allowed for security reasons."

        try:
            # Evaluate the expression in a restricted environment
            # __builtins__ is strictly set to None to block any system function calls
            res = eval(expr, {"__builtins__": None}, self.safe_math_names)
            return str(res)
        except Exception as e:
            return f"Error evaluating math expression: {str(e)}"

    def safe_read_workspace_file(self, file_path: str) -> str:
        """Safely read a file from the workspace, ensuring no path traversal.
        
        Args:
            file_path: The file path relative to the workspace root.
            
        Returns:
            Content of the file or error.
        """
        # Resolve target path and verify it lies strictly within the workspace
        target = Path(self.workspace_root / file_path).resolve()
        
        if not target.is_relative_to(self.workspace_root):
            return "Error: Path Traversal Attempt Blocked. Access outside of workspace is prohibited."

        if not target.exists():
            return f"Error: File '{file_path}' does not exist."

        if not target.is_file():
            return f"Error: '{file_path}' is not a file."

        # Protect sensitive configurations/secrets files from being read by the agent
        sensitive_files = {".env", "settings.py", "security_events.jsonl", "audit.log"}
        if target.name in sensitive_files or target.suffix in {".pem", ".key", ".db"}:
            return "Error: Access Denied. Reading sensitive security configuration or secret files is prohibited."

        try:
            # Limit file reads to 50KB to prevent memory exhaustion / DOS attacks
            size_limit = 50 * 1024
            if target.stat().st_size > size_limit:
                return "Error: File exceeds safe reading size limit (50KB)."
                
            return target.read_text(encoding="utf-8", errors="replace")
        except Exception as e:
            return f"Error reading file: {str(e)}"

    def mock_fetch_weather(self, location: str) -> str:
        """Mock weather lookup tool to keep execution self-contained and safe.
        
        Args:
            location: The city/region name.
            
        Returns:
            Mocked weather report string.
        """
        loc_lower = location.lower().strip()
        if "london" in loc_lower:
            return "Weather in London: Rain, 15°C, Humidity 85%, Wind 12km/h."
        elif "tokyo" in loc_lower:
            return "Weather in Tokyo: Clear, 22°C, Humidity 50%, Wind 5km/h."
        elif "delhi" in loc_lower:
            return "Weather in Delhi: Sunny, 38°C, Humidity 30%, Wind 8km/h."
        elif "new york" in loc_lower:
            return "Weather in New York: Partly Cloudy, 20°C, Humidity 60%, Wind 15km/h."
        else:
            return f"Weather in {location}: Moderate, 21°C, Humidity 55%."
