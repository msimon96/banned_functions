# Test Coverage Analysis

## Current State (Before This Work)

The codebase had **zero tests** — no test files, no test framework, no CI/CD pipeline.

## Coverage After Initial Test Suite

```
Name                  Stmts   Miss  Cover   Missing
---------------------------------------------------
banned_functions.py      87      3    97%   122-123, 173
```

**50 tests** across 4 test files, achieving **97% line coverage**.

### Uncovered Lines

| Lines | Location | Reason |
|-------|----------|--------|
| 122-123 | `iatCallback` ELF branch, BP deletion path | The ELF `Code_Near_Jump` path with pre-existing breakpoints requires a two-level `CodeRefsTo` mock chain that is difficult to wire up with `side_effect` |
| 173 | `if __name__ == '__main__'` | Module-level guard; tested implicitly by IDA Pro |

## Areas for Further Test Improvement

### 1. ELF Breakpoint Deletion (Priority: High)

The ELF (`Code_Near_Jump`) path for *deleting* existing breakpoints (lines 121-123) is not covered. This mirrors the add-BP path that is covered, but with `check_bpt` returning > 0. A targeted test with careful `CodeRefsTo` side-effect chaining would close this gap.

### 2. Integration-Style End-to-End Tests (Priority: High)

The current tests mock IDA APIs at the function level. An integration test that wires `ToggleBreakpoints` through a realistic `enum_import_names` callback flow — simulating IDA calling `iatCallback` for each import — would verify the full pipeline. This is the most impactful missing coverage since it tests the interaction between `ToggleBreakpoints` and `iatCallback`.

### 3. `loopflag` Behavior (Priority: Medium)

The `loopflag` variable in `iatCallback` prevents processing multiple `Code_Near_Call` xrefs for the same function. Tests should verify:
- A function with multiple `Code_Near_Call` xrefs only processes the first one
- `loopflag` doesn't leak across different function calls

### 4. Multiple xref Types for a Single Function (Priority: Medium)

A function could have xrefs of mixed types (e.g., both `Code_Near_Call` and `Data_Read`). The current tests only exercise one xref type per function. Tests should verify that `codeflag` guards correctly prevent double-processing when multiple xref types exist.

### 5. Banned List Maintenance (Priority: Medium)

The tests uncovered two data issues in `bannedList`:
- **Duplicate entry**: `MmAllocateContiguousMemorySpecifyCache` appears twice (lines 68-69)
- **Count mismatch**: README claims 121 functions but the list has 130 entries (129 unique)

Additional tests could cross-reference the list against the official Microsoft SDL `banned.h` header to detect drift.

### 6. Case-Sensitivity Regression Tests (Priority: Low)

The script uses exact case-sensitive matching (`name in bannedList`). Windows APIs are typically case-insensitive, so a binary importing `STRCPY` would not be flagged. Tests document this behavior but a case-insensitive matching mode could be added and tested.

### 7. Output Format Verification (Priority: Low)

The current output tests check for key phrases ("Breakpoints added", etc.) but don't verify the exact format of address output (e.g., `0x%08x` formatting). Stricter output tests would catch formatting regressions.

### 8. Global State Isolation (Priority: Low)

The script relies on mutable global variables (`checked`, `bpflag`, `codeflag`) that are never reset between runs within the same IDA session. Tests should verify that running `ToggleBreakpoints()` twice in sequence correctly toggles breakpoints off, which requires the globals to accumulate state properly.

## Test File Inventory

| File | Tests | Focus |
|------|-------|-------|
| `conftest.py` | — | IDA module mocking, `fresh_module` fixture |
| `test_banned_list.py` | 10 | Data integrity of `bannedList` |
| `test_iat_callback.py` | 20 | All three binary type paths in `iatCallback` |
| `test_toggle_breakpoints.py` | 10 | `ToggleBreakpoints` orchestration and output |
| `test_edge_cases.py` | 10 | State management, xref types, case sensitivity |

## Running Tests

```bash
# Run all tests
python -m pytest -v

# Run with coverage
python -m pytest --cov=banned_functions --cov-report=term-missing
```
