# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

import pytest
from volatility3.plugins.linux.rpi import dtchanges as rpi


class TestChangesTests:
    @pytest.fixture(autouse=True)
    def _setup(self, request):
        self.boot = {("/", "compatible"): (b"raspberrypi,4-model-b\x00", 100)}
        self.live = self.boot.copy()

    def compare(self, **kwargs):
        return rpi.dtchanges_compare(
            self.boot, self.live, {"/", "/uart@1"}, {"/", "/uart@1"}, **kwargs
        )

    def test_unchanged(self):
        assert self.compare()[0][0] == "No changes"

    def test_identical_modified_sources_do_not_establish_integrity(self):
        self.boot["/uart@1", "status"] = (b"disabled\x00", 100)
        self.live["/uart@1", "status"] = (b"disabled\x00", 200)
        row = self.compare()[0]
        assert row[0] == "No changes"
        assert "baseline=not-authenticated" in row[5]
        assert "integrity=not-assessed" in row[5]

    def test_legitimate_runtime_change_is_only_a_difference(self):
        self.boot["/uart@1", "status"] = (b"disabled\x00", 100)
        self.live["/uart@1", "status"] = (b"okay\x00", 200)
        rows = self.compare()
        assert rows[1][0] == "Modified"
        assert "differences-do-not-establish-maliciousness" in rows[0][5]

    def test_synthesized_name_shape_does_not_authenticate_origin(self):
        self.live["/uart@1", "name"] = (b"uart\x00", 200)
        rows = self.compare()
        assert rows[0][0] == "No changes"
        assert "generated-name=1" in rows[0][5]
        assert "integrity=not-assessed" in rows[0][5]
        assert self.compare(include_generated=True)[1][0] == "GeneratedName"

    def test_incomplete_comparison_has_no_equality_verdict(self):
        rows = self.compare(diagnostics=["unreadable retained FDT"])
        assert len(rows) == 1
        assert rows[0][0] == "Unavailable"
        assert "No changes" not in str(rows)

    def test_modified_binary_and_addresses(self):
        self.boot["/", "reg"] = (b"\xff\x00", 100)
        self.live["/", "reg"] = (b"\xff\x01", 200)
        row = self.compare()[1]
        assert row[0] == "Modified"
        assert row[6:] == ("0x64", "0xc8", "ff00", "ff01")

    def test_added_removed_and_empty(self):
        self.boot["/", "old"] = (b"", 1)
        self.live["/", "new"] = (b"", 2)
        rows = self.compare()[1:]
        assert [r[0] for r in rows] == ["Added", "Removed"]
        assert rows[0][3:5] == ("(absent)", "(empty)")

    def test_generated_exact_and_opt_in(self):
        self.live["/uart@1", "name"] = (b"uart\x00", 2)
        assert self.compare()[0][0] == "No changes"
        assert self.compare(include_generated=True)[1][0] == "GeneratedName"

    def test_custom_name_not_hidden(self):
        self.live["/uart@1", "name"] = (b"other\x00", 2)
        assert self.compare()[1][0] == "Added"

    def test_existing_name_change_not_hidden(self):
        self.boot["/uart@1", "name"] = (b"old\x00", 1)
        self.live["/uart@1", "name"] = (b"uart\x00", 2)
        assert self.compare()[1][0] == "Modified"

    def test_empty_nodes(self):
        rows = rpi.dtchanges_compare(self.boot, self.live, {"/", "/old"}, {"/", "/new"})
        assert [r[0] for r in rows] == ["Summary", "NodeAdded", "NodeRemoved"]

    def test_new_node_name_not_suppressed(self):
        self.live["/new", "name"] = (b"new\x00", 2)
        rows = rpi.dtchanges_compare(self.boot, self.live, {"/"}, {"/", "/new"})
        assert [r[0] for r in rows] == ["Summary", "NodeAdded", "Added"]

    def test_incomplete_never_reports_deletion(self):
        self.live = {}
        assert (
            self.compare(diagnostics=["property-limit-reached"])[0][0] == "Unavailable"
        )

    def test_identity_both_sources(self):
        for target in (self.boot, self.live):
            before = target.copy()
            target["/", "compatible"] = (b"generic\x00", 0)
            assert self.compare()[0][0] == "Unavailable"
            target.update(before)


@pytest.mark.parametrize("failure", [None, "corrupt", "missing", "partial"])
def test_acquisition_with_real_objects(
    dt_factory, fdt_factory, plugin_factory, failure
):
    import struct
    from volatility3.framework import exceptions
    from volatility3.plugins.linux.rpi import dtchanges

    boot = {"/": {"compatible": b"raspberrypi,4-model-b\0", "status": b"disabled\0"}}
    live = {"/": {"compatible": b"raspberrypi,4-model-b\0", "status": b"okay\0"}}
    blob = fdt_factory(boot)
    if failure == "corrupt":
        blob = bytes(4) + blob[4:]
    context, kernel, layer, nodes, props = dt_factory(live, fdt_blob=blob)
    if failure == "missing":
        layer.write(0x108, bytes(8))
    if failure == "partial":
        layer.write(props["/", "status"] + 16, struct.pack("<Q", 0xFFFFFFFF))
    plugin = plugin_factory(dtchanges.DtChanges, context, kernel)
    if failure:
        with pytest.raises((ValueError, exceptions.InvalidAddressException)):
            list(plugin._generator())
    else:
        rows = list(plugin._generator())
        assert len(rows) == 1
        assert rows[0][:5] == (
            "Modified",
            "/",
            "status",
            b"disabled\0".hex(),
            b"okay\0".hex(),
        )
