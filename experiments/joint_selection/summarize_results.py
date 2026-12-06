"""Summarize actual local campaigns; never inject historical measurements."""
from pathlib import Path
import csv
import hashlib
import json
import os

ROOT = Path(__file__).resolve().parent
RESULTS = Path(os.environ.get('ZIMDB_JOINT_RUN_DIR', str(ROOT / '.run'))) / 'results'


def main():
    datasets = [json.loads(p.read_text()) for p in sorted(RESULTS.glob('*/summary.json'))]
    if not datasets:
        raise SystemExit('No completed campaign summaries; run run_experiments.py first.')
    rows = []
    for dataset in datasets:
        assert dataset['status'] == 'PASS'
        for name, measured in dataset['rows'].items():
            repetitions = measured['repetitions']
            assert len(repetitions) == dataset['repeats']
            for repetition in repetitions:
                assert repetition['validation']['counter'] == 'PASS'
                assert repetition['validation']['index'] == 'PASS'
                assert repetition['solver']['serialized_raw_description_bytes'] == repetition['zstd']['raw_description_bytes']
                assert repetition['solver']['serialized_raw_description_bytes'] <= repetition['solver']['cost']
            rows.append(dict(
                dataset=dataset['dataset'], variant=name, repeats=len(repetitions),
                model_raw_bytes=measured['raw_description_bytes'],
                compact_raw_bytes=repetitions[0]['zstd']['raw_description_bytes'],
                zstd_full_image_bytes=measured['image_bytes'],
                median_pipeline_seconds=measured['median_pipeline_seconds'],
                optimal_generated_candidates=measured['optimum_certified_enumerated'],
                candidates_complete=measured['candidates_complete']))
        portfolio = dataset.get('portfolio')
        if portfolio is not None:
            image = Path(portfolio['path'])
            assert image.stat().st_size == portfolio['image_bytes']
            assert hashlib.sha256(image.read_bytes()).hexdigest() == portfolio['sha256']
            assert portfolio['image_bytes'] <= portfolio['legacy_image_bytes']
    with (RESULTS / 'all_results.csv').open('w', newline='', encoding='utf-8') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    summary = dict(status='PASS', unique_datasets=len(datasets),
                   measured_configurations=len(rows),
                   measured_candidate_repetitions=sum(row['repeats'] for row in rows),
                   scope='Current local component campaign; not whole-zone build, CRUD, or historical COM results.',
                   objective='Fixed-reference raw description; actual compressed image sizes reported separately.')
    (RESULTS / 'SUMMARY.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(summary))


if __name__ == '__main__':
    main()
