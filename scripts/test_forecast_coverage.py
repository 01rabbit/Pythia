import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

from forecast_coverage import audit


class CoverageTest(unittest.TestCase):
    def test_distinguish_gaps_empty_and_shadow(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            daily = root / 'forecasts/daily'
            shadow = root / 'candidates/e4-basket'
            for path in (daily, shadow):
                path.mkdir(parents=True)
            for n, rows in enumerate([[], [{}, {}]], 1):
                name = f'2026-01-0{n}.json'
                (daily / name).write_text(json.dumps({'forecasts': rows}))
                (shadow / name).write_text('{}')
            result = audit(root, date(2026, 1, 1), date(2026, 1, 15))
            self.assertEqual(result['issued'], 2)
            self.assertEqual(result['issued_days'], 1)
            self.assertEqual(result['empty_unknown'], 1)
            self.assertEqual(len(result['missing']), 13)
            self.assertEqual(result['e4_ledgers'], 2)
            self.assertEqual(result['e4_age_eligible'], 1)
            (daily / name).write_text('{"forecasts":null}')
            with self.assertRaises(ValueError):
                audit(root, date(2026, 1, 1), date(2026, 1, 15))


if __name__ == '__main__':
    unittest.main()
