from setuptools import setup

with open("README.md") as f:
    long_description = f.read()

setup(
    name="widgets",
    version="1.0.0",
    long_description=long_description,
    long_description_content_type="text/markdown",
    install_requires=["requests>=2.31"],
)
