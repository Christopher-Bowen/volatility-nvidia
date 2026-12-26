"""Map checkout assets into private package namespaces without duplicating sources."""
from setuptools import find_packages, setup
from setuptools.command.build_py import build_py


class RuntimeBuild(build_py):
    """Only the layer checker is an installed validation helper; acquisition tools stay out."""
    def find_package_modules(self, package, package_dir):
        if package == "nvforensics._tools":
            return [(package, "check_layers", "tools/check_layers.py")]
        return super().find_package_modules(package, package_dir)


setup(
    cmdclass={"build_py": RuntimeBuild},
    packages=find_packages(include=["nvforensics", "nvforensics.*"])
    + ["nvforensics._plugins"]
    + ["nvforensics._plugins." + p for p in find_packages("plugins")]
    + ["nvforensics._contract", "nvforensics._compat", "nvforensics._tools"],
    package_dir={
        "nvforensics._plugins": "plugins",
        "nvforensics._contract": "contract",
        "nvforensics._compat": "compat",
        "nvforensics._tools": "tools",
    },
)
