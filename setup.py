"""Setup configuration for Secure Code Review Automation Tool."""
from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

with open("requirements.txt", "r", encoding="utf-8") as fh:
    requirements = [line.strip() for line in fh if line.strip() and not line.startswith("#")]

setup(
    name="secure-code-review",
    version="1.0.0",
    author="Security Team",
    author_email="security@example.com",
    description="A comprehensive static code analysis tool for security vulnerabilities",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/xclusivecyberdev/Secure-Code-Review-Automation-Tool",
    packages=find_packages(where="src"),
    package_dir={"": "src"},
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Topic :: Security",
        "Topic :: Software Development :: Quality Assurance",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],
    python_requires=">=3.8",
    install_requires=requirements,
    entry_points={
        "console_scripts": [
            "secure-review=secure_code_review.cli:main",
        ],
    },
    include_package_data=True,
    package_data={
        "secure_code_review": [
            "rules/*.yaml",
            "templates/*.html",
        ],
    },
)
