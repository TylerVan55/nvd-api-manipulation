import pytest
from nvd_cve_analysis import request_cve_list


def test_request_cve_list():
    year = 2022
    month = 2
    test_cve_json = request_cve_list(year, month)
    assert isinstance(test_cve_json, dict)
    assert 'vulnerabilities' in test_cve_json
    assert isinstance(test_cve_json['vulnerabilities'], list)
    assert test_cve_json['vulnerabilities'][0]['cve']['published'][:7] == f'{year}-{month:02d}'
    assert test_cve_json['vulnerabilities'][-1]['cve']['published'][:7] == f'{year}-{month:02d}'
