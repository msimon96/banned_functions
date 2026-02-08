"""Tests for the banned functions list data integrity."""
import sys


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
