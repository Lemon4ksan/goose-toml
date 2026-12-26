# Task runner for goose-toml

set windows-shell := ["powershell.exe", "-NoLogo", "-ExecutionPolicy", "Bypass", "-Command"]

default:
    @just --list --unsorted

# Format all Goose source files in place
fmt:
    goose format toml.goose toml tests tools

# Verify Goose source formatting without modifying files
fmt-check:
    goose format --check toml.goose toml tests tools

# Check SPDX Apache-2.0 license headers
license-check:
    python tools/licensing.py --check

# Apply missing SPDX Apache-2.0 license headers
license-fix:
    python tools/licensing.py --fix

# Lint Python tooling with Ruff
lint:
    ruff check tools/

# Typecheck package and test suites via goose-lit
check target=".":
    goose-lit check "{{ target }}"

# Run LIT test suites via goose-lit
test pattern="tests":
    goose-lit "{{ pattern }}"

# Run static G-CRAP complexity gate
crap target="." threshold="25.0":
    goose-lit crap "{{ target }}" --threshold {{ threshold }}

# Run 10,000-seed differential fuzzing against Python stdlib tomllib
fuzz iters="10000":
    python tools/fuzz_toml.py --iters {{ iters }}
