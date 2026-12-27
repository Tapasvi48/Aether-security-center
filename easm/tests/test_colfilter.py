"""Column filters shared by the paged tables (easm/colfilter.py): what a filter keeps, and what each pick-list offers."""
import unittest

from easm import colfilter

ROWS = [{"asn": "AS1", "n": 0}, {"asn": "AS1", "n": 5}, {"asn": "AS2", "n": 500}, {"asn": "", "n": 5}]
COLS = {"asn": lambda r: r["asn"], "n": lambda r: colfilter.num_labels(r["n"])}


class ColumnFilters(unittest.TestCase):
    def rows(self, **p):
        return colfilter.apply(ROWS, COLS, p)[0]

    def test_no_filter_keeps_everything(self):
        self.assertEqual(len(self.rows()), 4)

    def test_values_of_one_column_are_any_of(self):
        self.assertEqual(len(self.rows(c_asn="AS1|AS2")), 3)

    def test_columns_combine(self):
        self.assertEqual(self.rows(c_asn="AS1", c_n="1–10"), [ROWS[1]])

    def test_unknown_value_matches_nothing(self):
        self.assertEqual(self.rows(c_asn="AS9"), [])

    def test_a_column_offers_its_other_values_while_filtered(self):
        _rows, facets = colfilter.apply(ROWS, COLS, {"c_asn": "AS1", "cols": "all"})
        self.assertIn("AS2", [o["value"] for o in facets["asn"]])

    def test_number_bands(self):
        def one(n):
            v = colfilter.num_labels(n)
            return v if isinstance(v, str) else list(v)[0]
        self.assertEqual([one(n) for n in (0, 10, 11, 101)], ["None", "1–10", "11–100", "Over 100"])


if __name__ == "__main__":
    unittest.main()
