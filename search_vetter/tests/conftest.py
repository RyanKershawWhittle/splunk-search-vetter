"""Pytest setup. Adds the app's bin/ to sys.path so `from lib.analyzer import ...` works."""
import os
import sys

APP_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(APP_ROOT, "bin"))
