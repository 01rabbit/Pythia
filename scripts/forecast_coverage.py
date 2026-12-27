"""Read-only coverage audit (#319, #284); never infer abstention from an empty array."""
import argparse
import json
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / 'forecaster'


def audit(root, start, end, today=None):
    if end < start:
        raise ValueError('end before start')
    # Forecast dates are JST. A day that has not arrived yet is not a gap.
    today = today or datetime.now(timezone(timedelta(hours=9))).date()
    if end > today:
        raise ValueError(f'end {end} is in the future (today is {today} JST)')
    out = dict(issued=0, issued_days=0, empty_unknown=0, missing=[],
               e1_ledgers=0, e4_ledgers=0, e4_age_eligible=0)
    for offset in range((end - start).days + 1):
        day = start + timedelta(days=offset)
        name = f'{day}.json'
        path = root / 'forecasts' / 'daily' / name
        if not path.exists():
            out['missing'].append(str(day))
        else:
            doc = json.loads(path.read_text(encoding='utf-8'))
            items = doc['forecasts']
            if not isinstance(items, list) or doc.get('_forecast_date', str(day)) != str(day):
                raise ValueError(str(path))
            out['issued'] += len(items)
            out['issued_days'] += bool(items)
            out['empty_unknown'] += not items
        # File presence only: no claims about sample size, completeness or outcomes.
        for folder, key in [('e1-skipped', 'e1'), ('e4-basket', 'e4')]:
            if (root / 'candidates' / folder / name).is_file():
                out[key + '_ledgers'] += 1
                if key == 'e4' and (end - day).days >= 14:
                    out['e4_age_eligible'] += 1
    return out


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('start', type=date.fromisoformat)
    parser.add_argument('end', type=date.fromisoformat)
    args = parser.parse_args()
    print(json.dumps(audit(ROOT, args.start, args.end), indent=2))
