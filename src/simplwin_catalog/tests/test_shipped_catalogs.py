import json

from simplwin_catalog.shipped_catalogs import shipped_stock_symbol_catalogs
from simplwin_project.adopt import CATALOG_KINDS, MAX_CATALOGS


def test_shipped_catalogs_are_adoptable_and_do_not_overlap():
    paths = shipped_stock_symbol_catalogs()
    assert paths and len(paths) <= MAX_CATALOGS
    names = []
    for path in paths:
        document = json.loads(path.read_bytes())
        assert document["schema_version"] in CATALOG_KINDS
        assert path.parent.name.startswith("stock-symbol-")
        names += [entry["canonical_name"] for entry in document["entries"]]
    assert len(names) == len(set(names))
    assert "or-2" in names
