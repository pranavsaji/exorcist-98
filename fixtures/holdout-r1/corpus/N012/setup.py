from setuptools import setup, Extension
from Cython.Build import cythonize

extensions = [Extension("fastmath.core", ["fastmath/core.pyx"])]

setup(
    name="fastmath",
    version="1.0.0",
    packages=["fastmath"],
    ext_modules=cythonize(extensions),
)
