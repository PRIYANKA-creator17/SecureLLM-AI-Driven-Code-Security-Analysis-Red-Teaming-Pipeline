"""Setup configuration for AI-Powered Security Pipeline."""

from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as f:
    long_description = f.read()

with open("requirements.txt", "r", encoding="utf-8") as f:
    requirements = [
        line.strip() for line in f
        if line.strip() and not line.startswith("#")
    ]

setup(
    name="ai-security-pipeline",
    version="1.0.0",
    author="AI Security Pipeline Team",
    description="AI-Powered Security Pipeline for automated code review, vulnerability detection, and LLM red teaming",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/yourusername/AI-Powered-Security-Pipeline",
    packages=find_packages(),
    package_data={
        "src": [
            "red_team/prompts.json",
            "reporting/templates/*.html",
        ],
    },
    include_package_data=True,
    python_requires=">=3.9",
    install_requires=requirements,
    entry_points={
        "console_scripts": [
            "ai-security-pipeline=src.cli:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Topic :: Security",
        "Topic :: Software Development :: Quality Assurance",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],
    keywords="security, code-review, llm, red-teaming, vulnerability-detection, ai, static-analysis",
)
