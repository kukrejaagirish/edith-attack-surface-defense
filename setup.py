from setuptools import setup, find_packages

setup(
    name="edith-attack-surface-defense",
    version="1.0.0",
    description="EDITH: Autonomous External Attack Surface Management & Rogue Asset Recon Engine",
    author="Mr. Girish Ramesh Kukreja",
    author_email="kukrejaagirish@gmail.com",
    packages=find_packages(),
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Topic :: Security",
        "Intended Audience :: Information Technology",
    ],
    python_requires=">=3.8",
    entry_points={
        "console_scripts": [
            "edith=edith.cli:main",
        ],
    },
)
