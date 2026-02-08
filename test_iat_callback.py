"""Tests for the iatCallback function.

iatCallback handles three binary calling patterns:
  codeflag=1 — PE/COFF direct IAT call (Code_Near_Call xref type)
  codeflag=0 — PE/COFF intermediary jmp to IAT (Data_Read xref type)
  codeflag=2 — ELF GOT/PLT (Code_Near_Jump xref type)

It also manages breakpoint toggle behavior (add on first run, delete on second).
"""
from unittest.mock import MagicMock, call


class TestIatCallbackReturnValue:
    """iatCallback must always return True for the IDA callback mechanism."""

    def test_returns_true_for_banned_function(self, fresh_module):
        mod, _ = fresh_module
        result = mod.iatCallback(0x1000, "strcpy", 0)
        assert result is True

    def test_returns_true_for_non_banned_function(self, fresh_module):
        mod, _ = fresh_module
        result = mod.iatCallback(0x1000, "malloc", 0)
        assert result is True

    def test_returns_true_for_empty_name(self, fresh_module):
        mod, _ = fresh_module
        result = mod.iatCallback(0x1000, "", 0)
        assert result is True


class TestIatCallbackFiltering:
    """iatCallback should only process functions that are in bannedList."""

    def test_skips_non_banned_function(self, fresh_module):
        mod, mocks = fresh_module
        mod.iatCallback(0x1000, "malloc", 0)
        mod.XrefsTo.assert_not_called()

    def test_processes_banned_function(self, fresh_module):
        mod, mocks = fresh_module
        xref_mock = MagicMock()
        xref_mock.type = 1
        mod.XrefsTo.return_value = [xref_mock]
        mod.XrefTypeName.return_value = "Code_Near_Call"
        mod.CodeRefsTo.return_value = []

        mod.iatCallback(0x1000, "strcpy", 0)
        mod.XrefsTo.assert_called_once_with(0x1000, 0)

    def test_skips_already_checked_function(self, fresh_module):
        mod, mocks = fresh_module
        mod.checked.append("strcpy")
        mod.iatCallback(0x1000, "strcpy", 0)
        mod.XrefsTo.assert_not_called()


class TestDirectIATCall:
    """Test codeflag=1 path: PE/COFF binaries with direct IAT calls."""

    def test_sets_codeflag_to_1(self, fresh_module):
        mod, mocks = fresh_module
        xref_mock = MagicMock()
        xref_mock.type = 1
        mod.XrefsTo.return_value = [xref_mock]
        mod.XrefTypeName.return_value = "Code_Near_Call"
        mod.CodeRefsTo.return_value = [0x2000]
        mod.check_bpt.return_value = 0

        mod.iatCallback(0x1000, "strcpy", 0)
        assert mod.codeflag == 1

    def test_adds_breakpoints_on_first_run(self, fresh_module):
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]

        xref_mock = MagicMock()
        xref_mock.type = 1
        mod.XrefsTo.return_value = [xref_mock]
        mod.XrefTypeName.return_value = "Code_Near_Call"
        mod.CodeRefsTo.return_value = [0x2000, 0x3000]
        mod.check_bpt.return_value = 0  # No existing breakpoints

        mod.iatCallback(0x1000, "strcpy", 0)

        assert idaapi.add_bpt.call_count == 2
        idaapi.add_bpt.assert_any_call(0x2000, 0, mod.BPT_SOFT)
        idaapi.add_bpt.assert_any_call(0x3000, 0, mod.BPT_SOFT)
        assert mod.bpflag == 1

    def test_deletes_breakpoints_on_second_run(self, fresh_module):
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]

        xref_mock = MagicMock()
        xref_mock.type = 1
        mod.XrefsTo.return_value = [xref_mock]
        mod.XrefTypeName.return_value = "Code_Near_Call"
        mod.CodeRefsTo.return_value = [0x2000, 0x3000]
        mod.check_bpt.return_value = 1  # Breakpoints exist

        mod.iatCallback(0x1000, "strcpy", 0)

        assert idaapi.del_bpt.call_count == 2
        idaapi.del_bpt.assert_any_call(0x2000)
        idaapi.del_bpt.assert_any_call(0x3000)
        assert mod.bpflag == 0

    def test_enables_breakpoints_after_adding(self, fresh_module):
        mod, mocks = fresh_module
        xref_mock = MagicMock()
        xref_mock.type = 1
        mod.XrefsTo.return_value = [xref_mock]
        mod.XrefTypeName.return_value = "Code_Near_Call"
        mod.CodeRefsTo.return_value = [0x2000]
        mod.check_bpt.return_value = 0

        mod.iatCallback(0x1000, "strcpy", 0)
        mod.enable_bpt.assert_called_once_with(0x2000, True)

    def test_appends_addresses_to_checked(self, fresh_module):
        mod, mocks = fresh_module
        xref_mock = MagicMock()
        xref_mock.type = 1
        mod.XrefsTo.return_value = [xref_mock]
        mod.XrefTypeName.return_value = "Code_Near_Call"
        mod.CodeRefsTo.return_value = [0x2000]
        mod.check_bpt.return_value = 0

        mod.iatCallback(0x1000, "strcpy", 0)
        assert "strcpy" in mod.checked
        assert 0x2000 in mod.checked


class TestIntermediaryJmpIAT:
    """Test codeflag=0 path: PE/COFF binaries with intermediary jmp to IAT."""

    def test_processes_data_read_xref_when_codeflag_is_0(self, fresh_module):
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]

        xref_mock = MagicMock()
        xref_mock.type = 2
        mod.XrefsTo.return_value = [xref_mock]
        mod.XrefTypeName.return_value = "Data_Read"
        mod.DataRefsTo.return_value = [0x5000]
        mod.CodeRefsTo.return_value = [0x6000]
        mod.check_bpt.return_value = 0

        mod.iatCallback(0x1000, "strcat", 0)

        idaapi.add_bpt.assert_called_once_with(0x6000, 0, mod.BPT_SOFT)
        assert mod.bpflag == 1

    def test_data_read_deletes_existing_breakpoints(self, fresh_module):
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]

        xref_mock = MagicMock()
        xref_mock.type = 2
        mod.XrefsTo.return_value = [xref_mock]
        mod.XrefTypeName.return_value = "Data_Read"
        mod.DataRefsTo.return_value = [0x5000]
        mod.CodeRefsTo.return_value = [0x6000]
        mod.check_bpt.return_value = 1  # BP exists

        mod.iatCallback(0x1000, "strcat", 0)
        idaapi.del_bpt.assert_called_once_with(0x6000)

    def test_data_read_skipped_when_codeflag_nonzero(self, fresh_module):
        """Data_Read path is guarded by codeflag == 0."""
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]

        mod.codeflag = 1  # Already set by a previous Code_Near_Call

        xref_mock = MagicMock()
        xref_mock.type = 2
        mod.XrefsTo.return_value = [xref_mock]
        mod.XrefTypeName.return_value = "Data_Read"

        mod.iatCallback(0x1000, "sprintf", 0)
        idaapi.add_bpt.assert_not_called()


class TestElfGotPlt:
    """Test codeflag=2 path: ELF binaries using GOT/PLT."""

    def test_sets_codeflag_to_2(self, fresh_module):
        mod, mocks = fresh_module

        xref_mock = MagicMock()
        xref_mock.type = 3
        mod.XrefsTo.return_value = [xref_mock]
        mod.XrefTypeName.return_value = "Code_Near_Jump"
        mod.DataRefsTo.return_value = [0x7000]
        mod.CodeRefsTo.return_value = [0x8000]
        # Second level CodeRefsTo (from PLT stub to actual callers)

        # We need CodeRefsTo to return different values on successive calls
        call_results = iter([[0x8000], [0x9000]])
        mod.CodeRefsTo.side_effect = lambda addr, flag: next(call_results)
        mod.check_bpt.return_value = 0

        mod.iatCallback(0x1000, "gets", 0)
        assert mod.codeflag == 2

    def test_adds_breakpoints_for_elf(self, fresh_module):
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]

        xref_mock = MagicMock()
        xref_mock.type = 3
        mod.XrefsTo.return_value = [xref_mock]
        mod.XrefTypeName.return_value = "Code_Near_Jump"
        mod.DataRefsTo.return_value = [0x7000]

        call_count = [0]
        def code_refs_side_effect(addr, flag):
            call_count[0] += 1
            if call_count[0] == 1:
                return [0x8000]  # PLT entry
            else:
                return [0x9000]  # Actual caller
        mod.CodeRefsTo.side_effect = code_refs_side_effect
        mod.check_bpt.return_value = 0

        mod.iatCallback(0x1000, "gets", 0)
        idaapi.add_bpt.assert_called_with(0x9000, 0, mod.BPT_SOFT)
        assert mod.bpflag == 1


class TestElfGotPltDeletion:
    """Test codeflag=2 path: ELF breakpoint deletion (previously uncovered lines 121-123)."""

    def test_deletes_breakpoints_for_elf(self, fresh_module):
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]

        xref_mock = MagicMock()
        xref_mock.type = 3
        mod.XrefsTo.return_value = [xref_mock]
        mod.XrefTypeName.return_value = "Code_Near_Jump"
        mod.DataRefsTo.return_value = [0x7000]

        call_count = [0]
        def code_refs_side_effect(addr, flag):
            call_count[0] += 1
            if call_count[0] == 1:
                return [0x8000]  # PLT entry
            else:
                return [0x9000]  # Actual caller
        mod.CodeRefsTo.side_effect = code_refs_side_effect
        mod.check_bpt.return_value = 1  # Breakpoints already exist

        mod.iatCallback(0x1000, "gets", 0)
        idaapi.del_bpt.assert_called_with(0x9000)
        idaapi.add_bpt.assert_not_called()

    def test_elf_deletion_does_not_set_bpflag(self, fresh_module):
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]

        xref_mock = MagicMock()
        xref_mock.type = 3
        mod.XrefsTo.return_value = [xref_mock]
        mod.XrefTypeName.return_value = "Code_Near_Jump"
        mod.DataRefsTo.return_value = [0x7000]

        call_count = [0]
        def code_refs_side_effect(addr, flag):
            call_count[0] += 1
            if call_count[0] == 1:
                return [0x8000]
            else:
                return [0x9000, 0xA000]
        mod.CodeRefsTo.side_effect = code_refs_side_effect
        mod.check_bpt.return_value = 1

        mod.iatCallback(0x1000, "gets", 0)
        assert mod.bpflag == 0
        assert idaapi.del_bpt.call_count == 2

    def test_elf_mixed_add_and_delete(self, fresh_module):
        """Some ELF call sites have BPs, some don't."""
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]

        xref_mock = MagicMock()
        xref_mock.type = 3
        mod.XrefsTo.return_value = [xref_mock]
        mod.XrefTypeName.return_value = "Code_Near_Jump"
        mod.DataRefsTo.return_value = [0x7000]

        call_count = [0]
        def code_refs_side_effect(addr, flag):
            call_count[0] += 1
            if call_count[0] == 1:
                return [0x8000]
            else:
                return [0x9000, 0xA000]
        mod.CodeRefsTo.side_effect = code_refs_side_effect
        mod.check_bpt.side_effect = [0, 1]  # First: no BP, second: has BP

        mod.iatCallback(0x1000, "gets", 0)
        idaapi.add_bpt.assert_called_once_with(0x9000, 0, mod.BPT_SOFT)
        idaapi.del_bpt.assert_called_once_with(0xA000)


class TestMultipleFunctions:
    """Test processing multiple banned functions in sequence."""

    def test_multiple_different_banned_functions(self, fresh_module):
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]

        xref_mock = MagicMock()
        xref_mock.type = 1
        mod.XrefsTo.return_value = [xref_mock]
        mod.XrefTypeName.return_value = "Code_Near_Call"
        mod.CodeRefsTo.return_value = [0x2000]
        mod.check_bpt.return_value = 0

        mod.iatCallback(0x1000, "strcpy", 0)
        mod.iatCallback(0x1100, "strcat", 0)

        assert "strcpy" in mod.checked
        assert "strcat" in mod.checked
        assert idaapi.add_bpt.call_count == 2

    def test_same_function_only_processed_once(self, fresh_module):
        mod, mocks = fresh_module

        xref_mock = MagicMock()
        xref_mock.type = 1
        mod.XrefsTo.return_value = [xref_mock]
        mod.XrefTypeName.return_value = "Code_Near_Call"
        mod.CodeRefsTo.return_value = [0x2000]
        mod.check_bpt.return_value = 0

        mod.iatCallback(0x1000, "strcpy", 0)
        call_count_after_first = mocks["idaapi"].add_bpt.call_count

        mod.iatCallback(0x1200, "strcpy", 0)
        assert mocks["idaapi"].add_bpt.call_count == call_count_after_first
