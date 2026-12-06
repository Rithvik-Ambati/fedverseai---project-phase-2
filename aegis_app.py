"""Entry point kept for the deployed link: runs the full demo (demo_studio.py)."""
import os
import runpy

runpy.run_path(os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo_studio.py"), run_name="__main__")
