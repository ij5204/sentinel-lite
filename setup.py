"""
Setup script for Sentinel Lite
"""

from setuptools import setup, find_packages
from pathlib import Path

# Read README
readme_file = Path(__file__).parent / "README.md"
long_description = readme_file.read_text() if readme_file.exists() else ""

setup(
    name="sentinel-lite",
    version="0.1.0",
    description="Lightweight log monitoring and threat detection tool",
    long_description=long_description,
    long_description_content_type="text/markdown",
    author="Sentinel Team",
    packages=find_packages(),
    install_requires=[
        "pyyaml>=6.0",
        "python-dateutil>=2.8.2",
        "jinja2>=3.1.2",
    ],
    entry_points={
        'console_scripts': [
            'sentinel=sentinel.logwatch:main',
        ],
    },
    classifiers=[
        "Development Status :: 3 - Alpha",
        "Intended Audience :: System Administrators",
        "Topic :: Security",
        "Topic :: System :: Monitoring",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
    ],
    python_requires=">=3.8",
)
