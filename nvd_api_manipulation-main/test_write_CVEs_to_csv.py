import pytest
from nvd_cve_analysis import write_CVEs_to_csv
import csv
import re 

def test_write_CVEs_to_csv():
    year = 2022
    month = 2
    with open(f'cve-{year}-{month:02d}.csv') as f:
        reader = csv.DictReader(f)
        for row in reader: 
            assert row['year'] == year or row['year'] == str(year)
            assert row['month'] == month or row['month'] == str(month)
            assert row['attackComplexity'] in ['LOW', 'HIGH']
            assert re.search("[0-9]", row['baseScore']) 
            assert re.search("[0-9]", row['exploitabilityScore']) 
