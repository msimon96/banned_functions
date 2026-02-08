# Test Coverage Analysis

## Current State (Before This Work)

The codebase had **zero tests** — no test files, no test framework, no CI/CD pipeline.

## Final Coverage

```
Name                  Stmts   Miss  Cover   Missing
---------------------------------------------------
banned_functions.py      87      1    99%   173
```

**166 tests** across 6 test files, achieving **99% line coverage**.

### Uncovered Line

| Line | Location | Reason |
|------|----------|--------|
| 173 | `if __name__ == '__main__'` | Module-level guard; only runs when script is executed directly in IDA Pro |

## What Was Added

### Phase 1: Foundation (50 tests, 97% coverage)

- Test infrastructure with IDAPython mocking (`conftest.py`)
- Banned list data integrity tests
- Unit tests for all three `iatCallback` binary paths
- `ToggleBreakpoints` orchestration and output tests
- Edge case tests for global state, xref types, case sensitivity

### Phase 2: Expanded Coverage (116 additional tests, 99% coverage)

| Area | Tests Added | What It Covers |
|------|-------------|----------------|
| ELF BP deletion | 3 | Previously uncovered lines 122-123 (delete, no-bpflag, mixed) |
| Integration/E2E | 6 | Full `ToggleBreakpoints` -> `iatCallback` pipeline for all 3 binary types |
| Double-toggle cycle | 1 | Add-then-delete lifecycle across two `ToggleBreakpoints` calls |
| `loopflag` behavior | 2 | Multiple `Code_Near_Call` xrefs; no cross-function leakage |
| Mixed xref types | 2 | `Code_Near_Call` blocking `Data_Read`; `Data_Read` + unknown |
| Output formatting | 5 | Address `0x%08x` format, BP message format, ELF `=` vs `-` bug |
| Parametrized categories | 95 | Every banned function verified by category (string copy, concat, format, etc.) |
| `ToggleBreakpoints` edge cases | 2 | `codeflag=2` output branches for both bpflag states |
| `__main__` guard | 1 | Verified guard exists and calls `ToggleBreakpoints()` |

## Bugs Found by Tests

1. **Duplicate entry**: `MmAllocateContiguousMemorySpecifyCache` appears twice in `bannedList` (lines 68-69)
2. **Count mismatch**: README claims 121 banned functions but the list has 130 entries (129 unique)
3. **Inconsistent output format**: ELF `Added BP` message uses `=` (line 128) instead of `-` used by all other paths

## Test File Inventory

| File | Tests | Focus |
|------|-------|-------|
| `conftest.py` | — | IDA module mocking, `fresh_module` fixture |
| `test_banned_list.py` | 105 | Data integrity + parametrized category verification |
| `test_iat_callback.py` | 23 | All three binary paths + ELF deletion in `iatCallback` |
| `test_toggle_breakpoints.py` | 14 | `ToggleBreakpoints` orchestration, output, and `__main__` |
| `test_edge_cases.py` | 18 | State, xrefs, loopflag, mixed types, output formatting |
| `test_integration.py` | 6 | End-to-end pipeline for PE/COFF and ELF binaries |

## Running Tests

```bash
# Run all tests
python -m pytest -v

# Run with coverage
python -m pytest --cov=banned_functions --cov-report=term-missing

# Run a specific category
python -m pytest test_integration.py -v
python -m pytest test_banned_list.py::TestBannedListCategories -v
```
