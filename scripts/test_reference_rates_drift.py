import copy
import unittest

from reference_rates_drift import material_changes


def doc():
    return {
        "_generated_on": "2026-01-01",
        "_corpus": {"observation_end": "2026-01-01"},
        "reference_rates": {
            "measured": {"status": "measured", "pooled_from": None,
                         "observed": {"n": 20, "events": 2},
                         "estimate": {"posterior_mean": 0.12}},
            "unobservable": {"status": "structurally_unobservable", "pooled_from": None,
                             "observed": {"n": 5, "events": 0}, "estimate": None},
        },
    }


class DriftTest(unittest.TestCase):
    def setUp(self):
        self.before, self.after = doc(), doc()
        self.cell = self.after["reference_rates"]["measured"]

    def changes(self):
        return material_changes(self.before, self.after)

    def test_routine_growth_is_quiet(self):
        self.after["_generated_on"] = "2026-01-08"
        self.after["_corpus"]["observation_end"] = "2026-01-08"
        self.after["reference_rates"]["unobservable"]["observed"]["n"] = 9
        self.cell["observed"]["n"] = 21
        self.cell["estimate"]["posterior_mean"] = 0.1399
        self.assertEqual(self.changes(), [])

    def test_threshold_is_inclusive_in_both_directions(self):
        for mean in (0.14, 0.10):
            self.cell["estimate"]["posterior_mean"] = mean
            self.assertEqual(len(self.changes()), 1)

    def test_status_pooling_and_estimate_presence(self):
        for field, value in (("status", "insufficient_sample"), ("pooled_from", "pool"),
                             ("estimate", None)):
            self.after = copy.deepcopy(self.before)
            self.after["reference_rates"]["measured"][field] = value
            self.assertEqual(len(self.changes()), 1)

    def test_added_and_removed_cells(self):
        rates = self.after["reference_rates"]
        rates["new"] = rates.pop("measured")
        self.assertEqual(self.changes(), ["- measured: removed", "+ new: added"])

    def test_malformed_input_fails(self):
        del self.cell["estimate"]
        with self.assertRaises(KeyError):
            self.changes()
        self.after["reference_rates"] = {}
        with self.assertRaises(ValueError):
            self.changes()


if __name__ == "__main__":
    unittest.main()
