"""
Splunk UC Lifecycle Manager — entry point.

Usage:
    python main.py --help
    python main.py --uc UC001
    python main.py --uc UC001 --steps 1,2,3
    python main.py --all-ucs --steps 1,2,3
"""

from app.cli import app

if __name__ == "__main__":
    app()
