import pathlib
import re

from setuptools import find_namespace_packages, find_packages, setup

here = pathlib.Path(__file__).resolve().parent
version = re.search(
    r"__version__ = '([^']+)'",
    (here / 'agent_core_lib' / '__init__.py').read_text(encoding='utf-8'),
).group(1)
requirements = [
    line.strip()
    for line in (here / 'requirements.txt').read_text(encoding='utf-8').splitlines()
    if line.strip() and not line.startswith('#')
]
packages = find_packages(exclude=['tests', 'tests.*', '*.tests', '*.tests.*'])
packages += find_namespace_packages(include=['hydra_plugins.*'])

setup(
    name='agent_core_lib',
    version=version,
    author='shay tessler',
    author_email='shay@shay-te.com',
    description='Agent behavior, agent CLI transports and the sandbox they run in',
    long_description=(here / 'README.md').read_text(encoding='utf-8'),
    long_description_content_type='text/markdown',
    packages=sorted(set(packages)),
    install_requires=requirements,
    include_package_data=True,
    package_data={
        'agent_core_lib': ['config/*.yaml'],
        'sandbox_core_lib': ['Dockerfile', '*.sh', 'seccomp/*.json', '*.md'],
    },
    python_requires='>=3.10',
)
