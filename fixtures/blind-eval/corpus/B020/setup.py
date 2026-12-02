from setuptools import setup, Extension

ext = Extension("fastmath._core", sources=["src/core.c"], extra_compile_args=["-O3"])

setup(
    name="fastmath",
    version="0.3.0",
    ext_modules=[ext],
)
