from nvd_cve_analysis import *


if __name__ =="__main__":
    year = 2023
    month = 1
    print(request_cve_list(year, month))
    