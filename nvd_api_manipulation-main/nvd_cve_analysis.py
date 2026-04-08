'''
This program will download CVEs from the NVD and plot them
'''

# Must install requests: pip install requests
import requests

# Must install plotly: pip install plotly
from plotly.graph_objs import Bar, Scatter
from plotly import offline
# You may alternatively use matplotlib instead of plotly if desired

import urllib.parse
import os.path, hashlib
# For storing the results
import csv


def request_cve_list(year, month):
    ''' Get CVE info from NIST using requests and return a json object '''
    base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    start_date = f"{year}-{month:02d}-01T00:00:00.000"
    if month == 12:
        end_date = f"{year+1}-01-01T00:00:00.000"
    else:
        end_date = f"{year}-{month+1:02d}-01T00:00:00.000"

    params = {
        "pubStartDate": start_date,
        "pubEndDate": end_date,
        "resultsPerPage": 2000,
        "startIndex": 0
    }

    all_vulns = []
    total_results = 1

    while params["startIndex"] < total_results:
        r = requests.get(base_url, params=params)
        r.raise_for_status()
        data = r.json()

        total_results = data.get("totalResults", 0)
        all_vulns.extend(data.get("vulnerabilities", []))
        params["startIndex"] += params["resultsPerPage"]

    data["vulnerabilities"] = all_vulns
    return data


def write_CVEs_to_csv(year, month):
    ''' Task 1: write a CSV with key info in it '''
    
    filename = f"cve-{year}-{month:02d}.csv"

    if not os.path.isfile(filename):
        cve_json = request_cve_list(year, month)
        # Parse the JSON and write to CSV
        headers = [
            "cveid","month","year","pubdate","moddate",
            "exploitabilityScore","impactScore","vectorString",
            "attackVector","attackComplexity","privilegesRequired",
            "userInteraction","scope","confidentialityImpact",
            "integrityImpact","availabilityImpact","baseScore",
            "baseSeverity","description"
        ]

        with open(filename, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=headers)
            writer.writeheader()

            for item in cve_json["vulnerabilities"]:
                cve = item["cve"]
                metrics = cve.get("metrics", {}).get("cvssMetricV31", [])
                if not metrics:
                    continue

                m = metrics[0]
                cvss = m["cvssData"]

                writer.writerow({
                    "cveid": cve["id"],
                    "month": month,
                    "year": year,
                    "pubdate": cve["published"],
                    "moddate": cve["lastModified"],
                    "exploitabilityScore": m.get("exploitabilityScore",""),
                    "impactScore": m.get("impactScore",""),
                    "vectorString": cvss.get("vectorString",""),
                    "attackVector": cvss.get("attackVector",""),
                    "attackComplexity": cvss.get("attackComplexity",""),
                    "privilegesRequired": cvss.get("privilegesRequired",""),
                    "userInteraction": cvss.get("userInteraction",""),
                    "scope": cvss.get("scope",""),
                    "confidentialityImpact": cvss.get("confidentialityImpact",""),
                    "integrityImpact": cvss.get("integrityImpact",""),
                    "availabilityImpact": cvss.get("availabilityImpact",""),
                    "baseScore": cvss.get("baseScore",""),
                    "baseSeverity": cvss.get("baseSeverity",""),
                    "description": cve["descriptions"][0]["value"]
                })
    else:
        print(f"The following file already exists: {filename}")


def plot_CVEs(year,month,topnum=40):
    ''' Task 2: read that out and do a plot '''
    filename = f"cve-{year}-{month:02d}.csv"

    rows = []
    with open(filename, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            row["baseScore"] = float(row["baseScore"])
            row["exploitabilityScore"] = float(row["exploitabilityScore"])
            rows.append(row)

    rows = sorted(rows, key=lambda x: x["baseScore"], reverse=True)

    bar = Bar(
        x=[r["cveid"] for r in rows[:topnum]],
        y=[r["baseScore"] for r in rows[:topnum]],
        text=[r["description"] for r in rows[:topnum]]
    )
    offline.plot([bar], filename="cve-barplot.html")

    scatter = Scatter(
        x=[r["exploitabilityScore"] for r in rows],
        y=[r["baseScore"] for r in rows],
        mode="markers",
        text=[r["cveid"] for r in rows]
    )
    offline.plot([scatter], filename="cve-scatter.html")
    


if __name__ =="__main__":
    # Do not modify
    year = 2022
    month = 2

    write_CVEs_to_csv(year, month)
    plot_CVEs(year, month)
    h = hashlib.new('sha1')
    h.update(open("cve-2022-02.csv", encoding="utf-8") .read().encode("utf-8"))
    print(h.hexdigest())
