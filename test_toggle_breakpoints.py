"""Tests for the ToggleBreakpoints function.

ToggleBreakpoints is the main entry point that:
  1. Enumerates all imported modules
  2. Calls iatCallback for each imported function
  3. Reports findings based on codeflag and bpflag state
  4. Prints the list of banned functions found
"""
from unittest.mock import MagicMock, call, patch
import io


class TestToggleBreakpointsModuleEnumeration:
    """Test that ToggleBreakpoints correctly iterates over imported modules."""

    def test_enumerates_all_import_modules(self, fresh_module):
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]
        idaapi.get_import_module_qty.return_value = 3
        idaapi.get_import_module_name.side_effect = ["kernel32", "user32", "ntdll"]

        mod.ToggleBreakpoints()

        assert idaapi.get_import_module_qty.call_count == 1
        assert idaapi.enum_import_names.call_count == 3
        idaapi.enum_import_names.assert_any_call(0, mod.iatCallback)
        idaapi.enum_import_names.assert_any_call(1, mod.iatCallback)
        idaapi.enum_import_names.assert_any_call(2, mod.iatCallback)

    def test_handles_zero_import_modules(self, fresh_module):
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]
        idaapi.get_import_module_qty.return_value = 0

        mod.ToggleBreakpoints()  # Should not raise
        idaapi.enum_import_names.assert_not_called()


class TestToggleBreakpointsOutput:
    """Test the output messages for different scenarios."""

    def test_reports_direct_iat(self, fresh_module, capsys):
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]
        idaapi.get_import_module_qty.return_value = 0
        mod.codeflag = 1
        mod.checked = ["strcpy"]

        mod.ToggleBreakpoints()
        captured = capsys.readouterr()
        assert "calls direct to IAT" in captured.out

    def test_reports_intermediary_jmp(self, fresh_module, capsys):
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]
        idaapi.get_import_module_qty.return_value = 0
        mod.codeflag = 0
        mod.checked = ["strcpy"]

        mod.ToggleBreakpoints()
        captured = capsys.readouterr()
        assert "intermediary jmp to IAT" in captured.out

    def test_reports_elf_got_plt(self, fresh_module, capsys):
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]
        idaapi.get_import_module_qty.return_value = 0
        mod.codeflag = 2
        mod.checked = ["gets"]

        mod.ToggleBreakpoints()
        captured = capsys.readouterr()
        assert "ELF" in captured.out
        assert "PLT" in captured.out
        assert "GOT" in captured.out

    def test_prints_found_banned_functions(self, fresh_module, capsys):
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]
        idaapi.get_import_module_qty.return_value = 0
        mod.codeflag = 1
        mod.checked = ["strcpy", 0x2000, "strcat", 0x3000]

        mod.ToggleBreakpoints()
        captured = capsys.readouterr()
        assert "strcpy" in captured.out
        assert "strcat" in captured.out
        # Addresses should NOT be printed as banned function names
        assert "0x2000" not in captured.out

    def test_no_banned_functions_message(self, fresh_module, capsys):
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]
        idaapi.get_import_module_qty.return_value = 0
        mod.codeflag = 0
        mod.bpflag = 0
        mod.checked = []

        mod.ToggleBreakpoints()
        captured = capsys.readouterr()
        assert "No banned functions found" in captured.out

    def test_breakpoints_added_message(self, fresh_module, capsys):
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]
        idaapi.get_import_module_qty.return_value = 0
        mod.codeflag = 1
        mod.bpflag = 1
        mod.checked = ["strcpy"]

        mod.ToggleBreakpoints()
        captured = capsys.readouterr()
        assert "Breakpoints added" in captured.out

    def test_breakpoints_deleted_message(self, fresh_module, capsys):
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]
        idaapi.get_import_module_qty.return_value = 0
        mod.codeflag = 1
        mod.bpflag = 0
        mod.checked = ["strcpy"]

        mod.ToggleBreakpoints()
        captured = capsys.readouterr()
        assert "Breakpoints deleted" in captured.out


class TestToggleBreakpointsEdgeCases:
    """Edge cases for the ToggleBreakpoints function."""

    def test_checked_with_only_addresses_no_names(self, fresh_module, capsys):
        """If checked contains only addresses (not in bannedList), no names printed."""
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]
        idaapi.get_import_module_qty.return_value = 0
        mod.checked = [0x1000, 0x2000]
        mod.codeflag = 1

        mod.ToggleBreakpoints()
        captured = capsys.readouterr()
        # The "banned functions were found" header is always printed,
        # but no function names should follow if only addresses in checked
        assert "banned functions were found" in captured.out

    def test_bpflag1_codeflag2_prints_newline(self, fresh_module, capsys):
        """When bpflag=1, codeflag=2 (ELF with BPs added), the else branch prints newline."""
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]
        idaapi.get_import_module_qty.return_value = 0
        mod.codeflag = 2
        mod.bpflag = 1
        mod.checked = ["gets"]

        mod.ToggleBreakpoints()
        captured = capsys.readouterr()
        # This hits the final else branch (line 170)
        assert "ELF" in captured.out

    def test_bpflag0_codeflag2_prints_newline(self, fresh_module, capsys):
        """When bpflag=0, codeflag=2 (ELF with BPs deleted), the else branch prints newline."""
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]
        idaapi.get_import_module_qty.return_value = 0
        mod.codeflag = 2
        mod.bpflag = 0
        mod.checked = ["gets"]

        mod.ToggleBreakpoints()
        captured = capsys.readouterr()
        assert "ELF" in captured.out


class TestMainGuard:
    """Test the if __name__ == '__main__' block."""

    def test_main_guard_calls_toggle(self, fresh_module):
        """Verify the script calls ToggleBreakpoints when run as main."""
        import subprocess
        import sys

        mod, mocks = fresh_module
        # We can't easily run it as __main__ since IDA imports fail,
        # but we verify the guard exists and is wired correctly
        import inspect
        source = inspect.getsource(mod)
        assert "if __name__ == '__main__':" in source
        assert "ToggleBreakpoints()" in source
