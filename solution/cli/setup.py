"""Legacy shim: all package metadata lives in pyproject.toml (ADR-0023).

Kept so `pip install -e solution/cli` keeps working with older pip and setuptools.
"""
from setuptools import setup

setup()
