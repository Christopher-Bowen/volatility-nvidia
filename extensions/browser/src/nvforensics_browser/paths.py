"""Locate the installed browser Volatility adapters."""
from pathlib import Path

def plugin_path():return Path(__file__).resolve().parent/"_plugins"
def main():print(plugin_path())
