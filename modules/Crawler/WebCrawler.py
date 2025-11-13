import os
import requests

from abc import ABC, abstractmethod
from typing import Iterable, TypedDict, Union
from time import sleep
from datetime import datetime
from bs4 import BeautifulSoup as BS
from modules.Configures import MiscConfigures, CrawlersConfigures
from modules.Database import SnortCrawlerDatabase, FortinetCrawlerDatabase, Database
from modules.functions import format_string, exception_handler
from modules.Crawler.CVE import BaseCVE, CVE, NullCVE

misc_configs = MiscConfigures()
logger = misc_configs.get_logger(__name__)

crawler_configs = CrawlersConfigures()

class Crawler(ABC):
    _instance = None

    def __new__(cls, *args, **kwargs):
        cls._instance = cls._instance if cls._instance else super().__new__(cls)
        return cls._instance

    def __init__(self, base_url: str, database: Database) -> None:
        if not (all(isinstance(url, str) for url in base_url)): 
            raise TypeError(f"Expected list of strings.")
        self._base_url = base_url
        self._database = database
        self._fetch_contents: dict[int, str] = {}
        self._parse_results: dict[int, dict] = {}

    @abstractmethod
    def parse(self, id: str): ...
    
    @abstractmethod
    def crawl(self, url: str): ...
        
    @abstractmethod
    def get_results(self) -> dict[int, dict]: ...

    def get_missing(self) -> list[int]:
        id_of_contents = set(list(self._fetch_contents.keys()))
        id_of_results = set(list(self._parse_results.keys()))
        return list(id_of_contents - id_of_results)

class SnortCrawler(Crawler):

    class SnortDict(TypedDict):
        rule_id: str
        rule_name: str
        rule_explanation: str
        tactic: str
        technique: str
        cves: list[Union[CVE, NullCVE]]

    def __init__(self, base_url: str, database: SnortCrawlerDatabase) -> None:
        super().__init__(base_url, database)
        self._database = database
        self._base_command = r'curl --max-redirs 0'
        self._fetch_contents: dict[int, str] = {}
        self._parse_results: dict[int, SnortCrawler.SnortDict] = {}
        self._current_max_id = self._get_current_latest_ID() 
        self._incremental_base = crawler_configs.incremental_base
        self._exponential_base = crawler_configs.exponential_base
        self._current_exponential = None
           
    def _get_current_latest_ID(self) -> int:
        return self._database.fetch_latest_official_rule_id()
    
    def _get_exponential_value(self) -> int: 
        return crawler_configs.current_exponential

    def _get_max_attempt(self) -> int:
        # Assumption: Rule IDs fall within range [1, 99999]
        # Fetch next 50 rule IDs by default, then exponentially increase the number of IDs to fetch.
        if self._current_exponential is None:
            self._current_exponential = self._get_exponential_value()
        return self._incremental_base * self._exponential_base ** self._current_exponential
    
    def _generate_url_to_fetch(self, rule_id: int) -> str:
        return self._base_url.format(id = rule_id)
    
    def is_id_at_max(self):
        return self._current_max_id >= 99999
    
    @exception_handler(str, "")
    def crawl(self, url: str) -> str:
        command = f"{self._base_command} {url}"
        response = os.popen(command).read()
        sleep(5)
        return response

    def crawl_new_rules(self):
        cursor = self._current_max_id + 1
        max_attempts = self._get_max_attempt()
        threshold = self._current_max_id + max_attempts

        while (cursor < threshold) and (cursor < 99999):
            url = self._generate_url_to_fetch(cursor)
            if (content := self.crawl(url)) == '':
                cursor += 1
                continue
            self._fetch_contents[cursor] = content
            cursor += 1
            threshold = cursor + max_attempts

    def crawl_old_rules(self, snort_ids: list[int]):
        for id in snort_ids:
            url = self._generate_url_to_fetch(id)
            if (content := self.crawl(url)) == '':
                continue
            self._fetch_contents[id] = content

    def update_current_exponential(self):
        if self.is_id_at_max():
            crawler_configs.current_exponential = 0
        else:
            crawler_configs.current_exponential += 1

        crawler_configs.save_crawler_config()


    @exception_handler()
    def parse(self, id: int) -> SnortDict | None:
        logger.info(f"Parsing rule ID: {id}")
        content = BS(self._fetch_contents[id], 'lxml')
        rule_name = self._get_rule_name(content)
        rule_explanation = self._get_rule_explanation(content)
        tactic = self._get_tactic(content)
        technique = self._get_technique(content)
        cves = self._get_cves(content)
        return SnortCrawler.SnortDict(
            rule_id = f"1-{id}",
            rule_name = rule_name,
            rule_explanation = rule_explanation,
            tactic = tactic,
            technique = technique,
            cves = cves
        )

    def parse_all(self):
        self._parse_results = {id: result for id in self._fetch_contents.keys() if (result := self.parse(id)) is not None}
    
    def get_results(self) -> dict[int, SnortDict]:
        return self._parse_results

    def _get_rule_name(self, content: BS) -> str:
        if (alert_message := content.find('h3', string='Alert Message')) is None: raise ValueError("Rule name not found.")
        if (rule_name := alert_message.find_next('p')) is None: raise ValueError("Rule name not found.")
        return format_string(rule_name.text)
    
    @exception_handler(str, "")
    def _get_rule_explanation(self, content: BS) -> str:
        if (rule_explanation := content.find('h3', string='Rule Explanation')) is None: raise ValueError("Rule explanation not found.")
        if (explanation := rule_explanation.find_next('p')) is None: raise ValueError("Rule explanation not found.")
        return format_string(explanation.text)
    
    @exception_handler(str, "")
    def _get_tactic(self, content: BS) -> str:
        if (tactic := content.find('p', class_='mitre-tactic')) is None: raise ValueError("Tactic not found.")
        if (tactic_value := tactic.find_next('a')) is None: raise ValueError("Tactic not found.")
        return format_string(tactic_value.text)
    
    @exception_handler(str, "")
    def _get_technique(self, content: BS) -> str:
        if (technique := content.find('p', class_='mitre-technique')) is None: raise ValueError("Technique not found.")
        if (technique_value := technique.find_next('a')) is None: raise ValueError("Technique not found.")
        return format_string(technique_value.text)
    
    def _get_cves(self, content: BS) -> list[Union[CVE, NullCVE]]:
        cve_list: Iterable[BS]
        if (cve_section := content.find('div', class_='cve-area')) is None: return [BaseCVE.cve_factory("")]
        if not (cve_list := cve_section.find_all('span', class_='cve-entry')): return [BaseCVE.cve_factory("")]
        return [BaseCVE.cve_factory(format_string(cve_id.text)) for cve in cve_list if (cve_id := cve.find('a'))]


class FortinetCrawler(Crawler):

    class FortinetDict(TypedDict):
        rule_id: str
        rule_name: str
        rule_desc: str
        impact_data: str
        recommend_act: str
        create_src: str
        update_src: str
        severity_num: int
        cves: list[Union[CVE, NullCVE]]

    def __init__(self, base_url: str, database: FortinetCrawlerDatabase):
        super().__init__(base_url, database)
        self._database = database
        self._db_ids = self._get_db_ids()
        self._year_content: dict[str, str] = {}
        self._year_pages: dict[str, range] = {}
        self._year_page_contents: dict[str, str] = {}
        self._web_ids = set()
        self._fetch_contents: dict[str, str] = {}
        self._parse_results: dict[str, FortinetCrawler.FortinetDict] = {}
        
    def _get_db_ids(self) -> set[str]:
        return self._database.fetch_fortinet_rule_ids()
    
    @exception_handler(str, "")
    def crawl(self, url: str) -> str:
        response = requests.get(url).text
        sleep(5)
        return response
    
    def crawl_year_contents(self):
        result = {}
        condition_string = "?type=ips&date={year}"
        start_year = 2023
        current_year = datetime.now().year
        for year in range(start_year, current_year + 1):
            url = self._base_url + condition_string.format(year = str(year))
            result[str(year)] = self.crawl(url)
        self._year_content = result

    def get_year_pages(self):
        result = {}
        page_items: list[BS]
        for year, content in self._year_content.items():
            soup = BS(content, 'lxml')
            if (page_items := soup.find_all("li", class_="page-item")) == []:
                logger.warning(f"Page items not found for year {year}.")
                continue
            last_page = page_items[-2].find('a').text
            result[str(year)] = range(1, int(last_page) + 1)
        self._year_pages = result

    def crawl_year_page_contents(self):
        result = {}
        condition_string = "?type=ips&date={year}&page={page_num}"
        for year, pages in self._year_pages.items():
            for page in pages:
                url = self._base_url + condition_string.format(year = str(year), page_num = str(page))
                result[str(year) + str(page)] = self.crawl(url)
        self._year_page_contents = result

    def get_web_ids(self):
        rule_items: list[BS]
        rule_ids = []
        for content in self._year_page_contents.values():
            soup = BS(content, 'lxml')
            if (table_body := soup.find('section', class_='table-body')) is None: continue
            if (rule_items := table_body.find_all('div', class_='row')) == []: continue
            for rule in rule_items:
                onclick = rule['onclick']
                rule_ids.append(self._get_id_from_href(onclick))
        self._web_ids = set(rule_ids)

    def _get_id_from_href(self, url: str) -> str:
        return url.split('/')[-1].strip("'")
    
    def _generate_url_to_fetch(self, rule_id: str) -> str:
        return f"{self._base_url}/ips/{rule_id}"
    
    def crawl_new_rules(self):
        new_rule_ids = self._web_ids - self._db_ids
        new_rule_ids = list(new_rule_ids)
        for rule_id in new_rule_ids:
            url = self._generate_url_to_fetch(rule_id)
            if (content := self.crawl(url)) == '':
                continue
            self._fetch_contents[rule_id] = content

    def crawl_old_rules(self, fortinet_ids: list[str]):
        for id in fortinet_ids:
            url = self._generate_url_to_fetch(id)
            if (content := self.crawl(url)) == '':
                continue
            self._fetch_contents[id] = content

    def _get_rule_name(self, content: BS) -> str: 
        if (rule_name := content.find('h1', class_='title')) is None: raise ValueError("Rule name not found.")
        return format_string(rule_name.text)

    @exception_handler(str, "")
    def _get_description(self, content: BS) -> str: 
        all_h3: list[BS]
        if (all_h3 := content.find_all('h3')) == []: raise ValueError("Description not found.")
        for h3 in all_h3:
            if h3.text.strip() == 'Description':
                return format_string(h3.find_next_sibling('p').text)
        raise ValueError("Description not found.")

    @exception_handler(str, "")
    def _get_impact_data(self, content: BS) -> str: 
        all_h3: list[BS]
        if (all_h3 := content.find_all('h3')) == []: raise ValueError("Impact data not found.")
        for h3 in all_h3:
            if h3.text.strip() == 'Impact':
                return format_string(h3.find_next_sibling('p').text)
        raise ValueError("Impact data not found.")

    @exception_handler(str, "")
    def _get_recommend_act(self, content: BS) -> str: 
        all_h3: list[BS]
        if (all_h3 := content.find_all('h3')) == []: raise ValueError("Recommendation not found.")
        for h3 in all_h3:
            if h3.text.strip() == 'Recommended Actions':
                return format_string(h3.find_next_sibling('p').text)
        raise ValueError("Recommendation not found.")

    @exception_handler(str, "")
    def _get_create_src(self, content: BS) -> str:
        cells: list[BS]
        if (table := content.select_one("table.table-responsive.meta")) is None: raise ValueError("Created source not found.")
        if (cells := table.find_all('td')) == []: raise ValueError("Created source not found.")
        for idx in range(len(cells)):
            if cells[idx].text.strip() == "Created" and (create_src := cells[idx + 1].text):
                return format_string(create_src)
        raise ValueError("Created source not found.")

    @exception_handler(str, "")
    def _get_update_src(self, content: BS) -> str:
        cells: list[BS]
        if (table := content.select_one("table.table-responsive.meta")) is None: raise ValueError("Updated source not found.")
        if (cells := table.find_all('td')) == []: raise ValueError("Updated source not found.")
        for idx in range(len(cells)):
            if cells[idx].text.strip() == "Updated" and (update_src := cells[idx + 1].text):
                return format_string(update_src)
        raise ValueError("Updated source not found.")

    @exception_handler(int, 0)
    def _get_severity_num(self, content: BS) -> int:
        cells: list[BS]
        spans: list[BS]
        alt_type = 'black-background-circle-icon'
        if (table := content.select_one("table.table-responsive.meta")) is None: raise ValueError("risk not found.")
        if (cells := table.find_all('td')) == []: raise ValueError("risk not found.")
        for idx in range(len(cells)):
            if (cells[idx].text.strip() == "Risk" and
                (container := cells[idx + 1].find('span')) is not None and
                (spans := container.find_all('span'))):
                risk_num = len([span
                                for span in spans 
                                if ((img := span.find('img')) is not None) and (img['alt'] == alt_type)]
                            )
                return risk_num
        raise ValueError("Risk not found.")

    def _get_cves(self, content: BS) -> list[Union[CVE, NullCVE]]:
        cells: list[BS]
        cves: list[BS]
        if (table := content.select_one("table.table.table-responsive.table-borderless.meta")) is None: return [BaseCVE.cve_factory("")]
        if (cells := table.find_all('td')) == []: return [BaseCVE.cve_factory("")]
        for idx in range(len(cells)):
            if cells[idx].text.strip() == "CVE ID" and (cves := cells[idx + 1].find_all('button')):
                cves = [format_string(cve.text) for cve in cves]
                return [BaseCVE.cve_factory(cve) for cve in cves]
        return [BaseCVE.cve_factory("")]
    
    @exception_handler()
    def parse(self, id: str) -> FortinetDict | None:
        logger.info(f"Parsing rule ID: {id}")
        content = BS(self._fetch_contents[id], 'lxml')
        rule_name = self._get_rule_name(content)
        rule_desc = self._get_description(content)
        impact_data = self._get_impact_data(content)
        recommend_act = self._get_recommend_act(content)
        create_src = self._get_create_src(content)
        update_src = self._get_update_src(content)
        severity_num = self._get_severity_num(content)
        cves = self._get_cves(content)
        return FortinetCrawler.FortinetDict(
            rule_id = id,
            rule_name = rule_name,
            rule_desc = rule_desc,
            impact_data = impact_data,
            recommend_act = recommend_act,
            create_src = create_src,
            update_src = update_src,
            severity_num = severity_num,
            cves = cves
        )
    
    def parse_all(self):
        self._parse_results = {id: result for id in self._fetch_contents.keys() if (result := self.parse(id)) is not None}

    def get_results(self) -> dict[int, FortinetDict]:
        return self._parse_results