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


class TestLoopflagBehavior:
    """Test the loopflag variable that prevents processing duplicate
    Code_Near_Call xrefs for the same function."""

    def test_only_first_code_near_call_processed(self, fresh_module):
        """When multiple Code_Near_Call xrefs exist, loopflag prevents re-entry."""
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]

        xref1 = MagicMock()
        xref1.type = 1
        xref2 = MagicMock()
        xref2.type = 1
        mod.XrefsTo.return_value = [xref1, xref2]
        mod.XrefTypeName.return_value = "Code_Near_Call"
        mod.CodeRefsTo.return_value = [0x2000]
        mod.check_bpt.return_value = 0

        mod.iatCallback(0x1000, "strcpy", 0)
        # CodeRefsTo is called once (for xref1), but xref2 is skipped by loopflag
        # The key assertion: only one round of BP additions
        assert mod.codeflag == 1

    def test_loopflag_does_not_leak_across_functions(self, fresh_module):
        """loopflag is local to iatCallback, so it resets per function call."""
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]

        xref = MagicMock()
        xref.type = 1
        mod.XrefsTo.return_value = [xref]
        mod.XrefTypeName.return_value = "Code_Near_Call"
        mod.CodeRefsTo.return_value = [0x2000]
        mod.check_bpt.return_value = 0

        mod.iatCallback(0x1000, "strcpy", 0)
        first_add_count = idaapi.add_bpt.call_count

        mod.iatCallback(0x1100, "strcat", 0)
        # Second function should also be processed (loopflag reset)
        assert idaapi.add_bpt.call_count == first_add_count + 1


class TestMixedXrefTypes:
    """Test behavior when a function has xrefs of multiple types."""

    def test_code_near_call_blocks_data_read(self, fresh_module):
        """If Code_Near_Call is seen first, codeflag=1 blocks Data_Read path."""
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]

        xref_call = MagicMock()
        xref_call.type = 1
        xref_data = MagicMock()
        xref_data.type = 2
        mod.XrefsTo.return_value = [xref_call, xref_data]

        call_count = [0]
        def xref_type_side_effect(type_val):
            call_count[0] += 1
            if type_val == 1:
                return "Code_Near_Call"
            return "Data_Read"
        mod.XrefTypeName.side_effect = xref_type_side_effect

        mod.CodeRefsTo.return_value = [0x2000]
        mod.check_bpt.return_value = 0

        mod.iatCallback(0x1000, "strcpy", 0)
        # Breakpoint added via Code_Near_Call path
        assert idaapi.add_bpt.call_count == 1
        assert mod.codeflag == 1
        # Data_Read path should be skipped because codeflag != 0
        mod.DataRefsTo.assert_not_called()

    def test_data_read_then_unknown_type(self, fresh_module):
        """Data_Read xref followed by an unknown type should process Data_Read only."""
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]

        xref_data = MagicMock()
        xref_data.type = 2
        xref_unknown = MagicMock()
        xref_unknown.type = 99
        mod.XrefsTo.return_value = [xref_data, xref_unknown]

        call_count = [0]
        def xref_type_side_effect(type_val):
            call_count[0] += 1
            if type_val == 2:
                return "Data_Read"
            return "Unknown_Type"
        mod.XrefTypeName.side_effect = xref_type_side_effect

        mod.DataRefsTo.return_value = [0x5000]
        mod.CodeRefsTo.return_value = [0x6000]
        mod.check_bpt.return_value = 0

        mod.iatCallback(0x1000, "strcat", 0)
        idaapi.add_bpt.assert_called_once_with(0x6000, 0, mod.BPT_SOFT)


class TestOutputFormatting:
    """Verify the exact format of printed output including address formatting."""

    def test_iat_address_format_in_output(self, fresh_module, capsys):
        """Address should be formatted as 0x%08x (zero-padded 8 hex digits)."""
        mod, mocks = fresh_module

        xref = MagicMock()
        xref.type = 1
        mod.XrefsTo.return_value = [xref]
        mod.XrefTypeName.return_value = "Code_Near_Call"
        mod.CodeRefsTo.return_value = [0x00401000]
        mod.check_bpt.return_value = 0

        mod.iatCallback(0x00600000, "strcpy", 0)
        captured = capsys.readouterr()

        assert "0x00600000" in captured.out
        assert "0x00401000" in captured.out

    def test_bp_added_message_format(self, fresh_module, capsys):
        mod, mocks = fresh_module

        xref = MagicMock()
        xref.type = 1
        mod.XrefsTo.return_value = [xref]
        mod.XrefTypeName.return_value = "Code_Near_Call"
        mod.CodeRefsTo.return_value = [0x2000]
        mod.check_bpt.return_value = 0

        mod.iatCallback(0x1000, "strcpy", 0)
        captured = capsys.readouterr()

        assert "=> 0x00002000 - Added BP" in captured.out

    def test_bp_deleted_message_format(self, fresh_module, capsys):
        mod, mocks = fresh_module

        xref = MagicMock()
        xref.type = 1
        mod.XrefsTo.return_value = [xref]
        mod.XrefTypeName.return_value = "Code_Near_Call"
        mod.CodeRefsTo.return_value = [0x2000]
        mod.check_bpt.return_value = 1

        mod.iatCallback(0x1000, "strcpy", 0)
        captured = capsys.readouterr()

        assert "=> 0x00002000 - Deleted BP" in captured.out

    def test_elf_uses_equals_instead_of_dash(self, fresh_module, capsys):
        """Note: Line 128 uses '=' instead of '-' for ELF Added BP output.
        This is likely a bug but we test for the actual behavior."""
        mod, mocks = fresh_module

        xref = MagicMock()
        xref.type = 3
        mod.XrefsTo.return_value = [xref]
        mod.XrefTypeName.return_value = "Code_Near_Jump"
        mod.DataRefsTo.return_value = [0x7000]

        call_count = [0]
        def code_refs_side_effect(addr, flag):
            call_count[0] += 1
            if call_count[0] == 1:
                return [0x8000]
            else:
                return [0x9000]
        mod.CodeRefsTo.side_effect = code_refs_side_effect
        mod.check_bpt.return_value = 0

        mod.iatCallback(0x1000, "gets", 0)
        captured = capsys.readouterr()

        # Line 128: "=> 0x%08x = Added BP" (uses '=' not '-')
        assert "= Added BP" in captured.out

    def test_function_found_header_format(self, fresh_module, capsys):
        mod, mocks = fresh_module

        xref = MagicMock()
        xref.type = 1
        mod.XrefsTo.return_value = [xref]
        mod.XrefTypeName.return_value = "Code_Near_Call"
        mod.CodeRefsTo.return_value = []

        mod.iatCallback(0x1000, "strcpy", 0)
        captured = capsys.readouterr()

        assert "Found function strcpy in IAT at 0x00001000" in captured.out
        assert "*** calls to strcpy ***" in captured.out
