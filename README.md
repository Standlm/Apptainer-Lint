
# Apptainer Linter

A static analysis and dependency validation tool
for Apptainer definition files.

## Features

- Definition file syntax validation
- Bootstrap environment identification
- Shell syntax validation
- Package manager compatibility checking
- Software installation order checking
- Experimental APT dependency resolution
- Multiple definition file support
- CI/CD integration

## Installation

Create a Python virtual environment:

    python3 -m venv .venv
    source .venv/bin/activate

Install the project:

    pip install -e .

Install development dependencies:

    pip install -e ".[dev]"

## Usage

Lint a definition file:

    apptainer-lint example.def

Lint multiple definition files:

    apptainer-lint first.def second.def

Enable dependency resolution:

    apptainer-lint --resolve example.def

Dependency resolution requires Apptainer, network
access, and suitable fakeroot permissions.

## Testing

    python -m pytest

## Exit Codes

- 0: No linting errors
- 1: One or more linting errors

Warnings do not cause a nonzero exit code.

## Limitations

- Multi-stage definitions are not supported.
- Shell command analysis is heuristic.
- Custom repositories are not tracked.
- Bootstrap packages are not fully inventoried.
- DNF and APK resolvers are not implemented.
- APT resolution uses the base image repositories.
- Successful linting does not guarantee a successful build


## Updates
    - 0.2.0 added sqlite caching and multithread downloads to speed up resolver
    - changed from syntax or resolver based checking to a comibination, ```--syntax-only``` can check for just syntax errors
    - Checks for apt updates after repository installation in the post section
