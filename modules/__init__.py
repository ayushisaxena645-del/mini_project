"""
Team 21 - Phishing Detection Engine Modules Package
Multimodal AI Brand Spoofing & Credential Harvesting Phishing Detection Engine
"""
import os

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BRANDS_FILE = os.path.join(PROJECT_ROOT, "brands.json")
DATABASE_PATH = os.path.join(PROJECT_ROOT, "instance", "history.db")
UPLOADS_DIR = os.path.join(PROJECT_ROOT, "uploads")
