"""Tests for the banned functions list data integrity."""
import sys
import pytest


class TestBannedListIntegrity:
    """Verify the banned functions list is complete and well-formed."""

    def test_banned_list_is_not_empty(self, fresh_module):
        mod, _ = fresh_module
        assert len(mod.bannedList) > 0

    def test_banned_list_expected_count(self, fresh_module):
        """The list actually contains 130 entries (129 unique + 1 duplicate).
        NOTE: The README claims 121 — that count is outdated."""
        mod, _ = fresh_module
        assert len(mod.bannedList) == 130

    def test_no_unexpected_duplicates(self, fresh_module):
        """Only the known duplicate (MmAllocateContiguousMemorySpecifyCache) should exist."""
        mod, _ = fresh_module
        seen = set()
        duplicates = []
        for name in mod.bannedList:
            if name in seen:
                duplicates.append(name)
            seen.add(name)
        assert duplicates == ["MmAllocateContiguousMemorySpecifyCache"], (
            f"Unexpected duplicates found: {duplicates}"
        )

    def test_all_entries_are_strings(self, fresh_module):
        mod, _ = fresh_module
        for entry in mod.bannedList:
            assert isinstance(entry, str), f"Non-string entry: {entry!r}"

    def test_no_empty_strings(self, fresh_module):
        mod, _ = fresh_module
        for entry in mod.bannedList:
            assert entry.strip() != "", "Empty or whitespace-only entry found"

    def test_no_leading_trailing_whitespace(self, fresh_module):
        mod, _ = fresh_module
        for entry in mod.bannedList:
            assert entry == entry.strip(), (
                f"Entry has leading/trailing whitespace: {entry!r}"
            )

    def test_known_critical_functions_present(self, fresh_module):
        """Key dangerous C functions must be in the list."""
        mod, _ = fresh_module
        critical = [
            "strcpy", "strcat", "sprintf", "gets", "scanf",
            "sscanf", "strncpy", "strncat", "vsprintf", "swprintf",
            "wcscpy", "wcscat", "wmemcpy",
        ]
        for func in critical:
            assert func in mod.bannedList, f"Critical function {func!r} missing"

    def test_kernel_pool_functions_present(self, fresh_module):
        """Windows kernel pool allocation banned functions must be present."""
        mod, _ = fresh_module
        kernel_funcs = [
            "ExAllocatePool", "ExAllocatePoolWithTag",
            "ExAllocatePoolWithQuota", "ExAllocatePoolWithQuotaTag",
            "ExAllocatePoolWithTagPriority", "MmMapIoSpace",
        ]
        for func in kernel_funcs:
            assert func in mod.bannedList, f"Kernel function {func!r} missing"

    def test_banned_list_is_a_list(self, fresh_module):
        """bannedList should be indexable and iterable."""
        mod, _ = fresh_module
        assert hasattr(mod.bannedList, "__getitem__")
        assert hasattr(mod.bannedList, "__iter__")

    def test_duplicate_last_entry(self, fresh_module):
        """Check for the known duplicate: MmAllocateContiguousMemorySpecifyCache
        appears twice in the source. This test documents the issue."""
        mod, _ = fresh_module
        count = mod.bannedList.count("MmAllocateContiguousMemorySpecifyCache")
        # This documents the existing duplicate — if fixed, update the test
        assert count == 2, (
            "MmAllocateContiguousMemorySpecifyCache duplicate was fixed or changed; "
            "update this test and the expected count"
        )


class TestBannedListCategories:
    """Verify that each category of banned functions from MS SDL is represented."""

    @pytest.mark.parametrize("func", [
        "strcpy", "strcpyA", "strcpyW", "wcscpy", "lstrcpy",
        "lstrcpyA", "lstrcpyW", "StrCpy", "StrCpyA", "StrCpyW",
        "StrCpyN", "StrCpyNA", "StrCpyNW", "lstrcpyn", "lstrcpynA",
        "lstrcpynW",
    ])
    def test_string_copy_functions(self, fresh_module, func):
        mod, _ = fresh_module
        assert func in mod.bannedList, f"String copy function {func!r} missing"

    @pytest.mark.parametrize("func", [
        "strcat", "strcatA", "strcatW", "wcscat", "lstrcat",
        "lstrcatA", "lstrcatW", "StrCat", "StrCatA", "StrCatW",
        "StrCatBuff", "StrCatBuffA", "StrCatBuffW", "StrCatChainW",
        "StrCatN", "StrCatNA", "StrCatNW",
    ])
    def test_string_concat_functions(self, fresh_module, func):
        mod, _ = fresh_module
        assert func in mod.bannedList, f"String concat function {func!r} missing"

    @pytest.mark.parametrize("func", [
        "sprintf", "sprintfA", "sprintfW", "vsprintf", "vswprintf",
        "swprintf", "nsprintf", "wsprintf", "wsprintfA", "wsprintfW",
        "wnsprintf", "wnsprintfA", "wnsprintfW", "_snprintf",
        "_snwprintf", "_stprintf", "vsnprintf",
    ])
    def test_format_string_functions(self, fresh_module, func):
        mod, _ = fresh_module
        assert func in mod.bannedList, f"Format string function {func!r} missing"

    @pytest.mark.parametrize("func", [
        "scanf", "sscanf", "wscanf", "snscanf", "snwscanf",
        "_stscanf", "_tscanf", "_sntscanf",
    ])
    def test_input_parsing_functions(self, fresh_module, func):
        mod, _ = fresh_module
        assert func in mod.bannedList, f"Input parsing function {func!r} missing"

    @pytest.mark.parametrize("func", [
        "gets", "_getts", "_gettws", "_getws",
    ])
    def test_gets_family(self, fresh_module, func):
        mod, _ = fresh_module
        assert func in mod.bannedList, f"gets family function {func!r} missing"

    @pytest.mark.parametrize("func", [
        "_itoa", "_i64toa", "_i64tow", "_ui64toa", "_ui64tow", "_ultoa",
    ])
    def test_numeric_conversion_functions(self, fresh_module, func):
        mod, _ = fresh_module
        assert func in mod.bannedList, f"Numeric conversion function {func!r} missing"

    @pytest.mark.parametrize("func", [
        "CharToOemA", "CharToOemW", "CharToOemBuffA", "CharToOemBuffW",
        "OemToCharA", "OemToCharW", "OemToCharBuffA", "OemToCharBuffW",
    ])
    def test_oem_conversion_functions(self, fresh_module, func):
        mod, _ = fresh_module
        assert func in mod.bannedList, f"OEM conversion function {func!r} missing"

    @pytest.mark.parametrize("func", [
        "_mbccpy", "_mbscpy", "_mbsnbcpy", "_mbsnbcat", "_mbsncat",
        "_mbsncpy", "_mbstok",
    ])
    def test_multibyte_string_functions(self, fresh_module, func):
        mod, _ = fresh_module
        assert func in mod.bannedList, f"Multibyte string function {func!r} missing"

    @pytest.mark.parametrize("func", [
        "makepath", "_splitpath", "_tmakepath", "_tsplitpath",
    ])
    def test_path_functions(self, fresh_module, func):
        mod, _ = fresh_module
        assert func in mod.bannedList, f"Path function {func!r} missing"

    @pytest.mark.parametrize("func", [
        "ExAllocatePool", "ExAllocatePoolWithTag",
        "ExAllocatePoolWithQuota", "ExAllocatePoolWithQuotaTag",
        "ExAllocatePoolWithTagPriority", "MmMapIoSpace",
        "MmAllocateContiguousMemorySpecifyCache",
        "ExInitializeNPagedLookasideList",
    ])
    def test_kernel_memory_functions(self, fresh_module, func):
        mod, _ = fresh_module
        assert func in mod.bannedList, f"Kernel memory function {func!r} missing"
