"""Tests for edge cases, global state management, and potential bugs."""
from unittest.mock import MagicMock


class TestGlobalStateReset:
    """The script uses global mutable state (checked, bpflag, codeflag).
    These tests verify behavior around state management."""

    def test_initial_checked_is_empty(self, fresh_module):
        mod, _ = fresh_module
        assert mod.checked == []

    def test_initial_bpflag_is_zero(self, fresh_module):
        mod, _ = fresh_module
        assert mod.bpflag == 0

    def test_initial_codeflag_is_zero(self, fresh_module):
        mod, _ = fresh_module
        assert mod.codeflag == 0

    def test_checked_accumulates_across_calls(self, fresh_module):
        """checked is never reset between calls — this is by design for toggle."""
        mod, mocks = fresh_module

        xref_mock = MagicMock()
        xref_mock.type = 1
        mod.XrefsTo.return_value = [xref_mock]
        mod.XrefTypeName.return_value = "Code_Near_Call"
        mod.CodeRefsTo.return_value = [0x2000]
        mod.check_bpt.return_value = 0

        mod.iatCallback(0x1000, "strcpy", 0)
        mod.iatCallback(0x1100, "strcat", 0)

        # Both names and the address should be in checked
        assert "strcpy" in mod.checked
        assert "strcat" in mod.checked
        assert 0x2000 in mod.checked


class TestXrefTypeHandling:
    """Test how different xref types are handled."""

    def test_unknown_xref_type_continues(self, fresh_module):
        """Xref types other than the three handled should hit the else/continue."""
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]

        xref_mock = MagicMock()
        xref_mock.type = 99
        mod.XrefsTo.return_value = [xref_mock]
        mod.XrefTypeName.return_value = "Unknown_Type"

        mod.iatCallback(0x1000, "strcpy", 0)
        # Should not crash and should not add breakpoints
        idaapi.add_bpt.assert_not_called()
        idaapi.del_bpt.assert_not_called()

    def test_no_xrefs_to_banned_function(self, fresh_module):
        """A banned function with no cross-references should be handled gracefully."""
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]
        mod.XrefsTo.return_value = []

        mod.iatCallback(0x1000, "strcpy", 0)
        idaapi.add_bpt.assert_not_called()

    def test_no_code_refs_in_direct_iat(self, fresh_module):
        """Code_Near_Call xref but CodeRefsTo returns empty — no breakpoints set."""
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]

        xref_mock = MagicMock()
        xref_mock.type = 1
        mod.XrefsTo.return_value = [xref_mock]
        mod.XrefTypeName.return_value = "Code_Near_Call"
        mod.CodeRefsTo.return_value = []

        mod.iatCallback(0x1000, "strcpy", 0)
        idaapi.add_bpt.assert_not_called()
        # codeflag should still be set to 1 because a Code_Near_Call was seen
        assert mod.codeflag == 1


class TestOrdinalParameter:
    """The ord parameter of iatCallback is required by IDA's enum_import_names
    but is unused by the script."""

    def test_ord_parameter_ignored(self, fresh_module):
        """Different ordinal values should not affect behavior."""
        mod, _ = fresh_module
        result1 = mod.iatCallback(0x1000, "malloc", 0)
        result2 = mod.iatCallback(0x1000, "free", 42)
        result3 = mod.iatCallback(0x1000, "realloc", -1)
        assert result1 is True
        assert result2 is True
        assert result3 is True


class TestCaseSensitivity:
    """The banned list matching is case-sensitive. Verify this behavior."""

    def test_case_sensitive_match(self, fresh_module):
        mod, _ = fresh_module
        # "strcpy" is in the list but "STRCPY" is not
        assert "strcpy" in mod.bannedList
        # Verify case sensitivity in iatCallback
        mod.XrefsTo.return_value = []
        mod.iatCallback(0x1000, "STRCPY", 0)
        # "STRCPY" should not have been added to checked
        assert "STRCPY" not in mod.checked

    def test_exact_case_required(self, fresh_module):
        mod, _ = fresh_module
        # "StrCpy" is in the list (Windows API casing)
        assert "StrCpy" in mod.bannedList
        assert "strcpy" in mod.bannedList
        # But mixed casing that's not in the list won't match
        assert "STRCPY" not in mod.bannedList
        assert "Strcpy" not in mod.bannedList


class TestBreakpointToggleConsistency:
    """Test that the add/delete toggle logic works correctly."""

    def test_bpflag_stays_zero_when_deleting(self, fresh_module):
        """When check_bpt > 0, breakpoints are deleted and bpflag should not be set."""
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]

        xref_mock = MagicMock()
        xref_mock.type = 1
        mod.XrefsTo.return_value = [xref_mock]
        mod.XrefTypeName.return_value = "Code_Near_Call"
        mod.CodeRefsTo.return_value = [0x2000, 0x3000]
        mod.check_bpt.return_value = 1  # Existing breakpoints

        mod.iatCallback(0x1000, "strcpy", 0)
        assert mod.bpflag == 0  # bpflag not set when deleting

    def test_mixed_breakpoint_state(self, fresh_module):
        """Some addresses have BPs, some don't — tests mixed check_bpt returns."""
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]

        xref_mock = MagicMock()
        xref_mock.type = 1
        mod.XrefsTo.return_value = [xref_mock]
        mod.XrefTypeName.return_value = "Code_Near_Call"
        mod.CodeRefsTo.return_value = [0x2000, 0x3000]
        # First call: no BP, second call: has BP
        mod.check_bpt.side_effect = [0, 1]

        mod.iatCallback(0x1000, "strcpy", 0)
        idaapi.add_bpt.assert_called_once_with(0x2000, 0, mod.BPT_SOFT)
        idaapi.del_bpt.assert_called_once_with(0x3000)
