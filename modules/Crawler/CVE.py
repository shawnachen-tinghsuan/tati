import requests
from re import search

from abc import ABC, abstractmethod
from typing import Union, TypeVar, Type, TypedDict
from time import sleep
from jmespath import search
from more_itertools import collapse

from modules.Configures import MiscConfigures, CrawlersConfigures
from modules.functions import exception_handler

Expected = TypeVar("Expected")

misc_configs = MiscConfigures()
logger = misc_configs.get_logger(__name__)

crawler_configs = CrawlersConfigures()

class BaseCVE(ABC):
    
    class CVSSDict(TypedDict):
        baseScore: float | None
        vectorString: str

    @abstractmethod
    def get_cvss(self) -> CVSSDict: ...

    @abstractmethod
    def get_cwe_ids(self) -> list[str]: ...

    @abstractmethod
    def get_assets(self) -> list[dict]: ...

    @abstractmethod
    def get_description(self) -> str: ...

    @abstractmethod
    def get_epss(self) -> float: ...

    @property
    @abstractmethod
    def empty(self) -> bool: ...

    @staticmethod
    def cve_factory(cve_id: str) -> Union["CVE", "NullCVE"]:
        if cve_id == "": return NullCVE()
        try:
            details = requests.get(
                f"{CVE.CVE_API_BASE_URL}{cve_id}", 
                headers=crawler_configs.cve_api_headers, 
                timeout=10
            ).json()
            sleep(3)
        except Exception:
            logger.warning(f"Failed to fetch data for CVE-{cve_id}.")
            return NullCVE()
        return CVE(cve_id, details)

class CVE(BaseCVE):
    CVE_API_BASE_URL = crawler_configs.cve_base_url
    EPSS_API_BASE_URL = crawler_configs.epss_base_url
    NOT_VALID_LIST = ["Empty", "Rejected"]

    def __init__(self, cve_id: str, details: dict) -> None:
        self.cve_id = cve_id
        self._details = details
        self.cve_matrices_path_expression = "vulnerabilities[0].cve.metrics"


    def _extract_value_from_json(self, json_content: dict, structure_string: str, expected_type: Type[Expected]) -> Expected | None:
        """
        Extracts a value from a nested JSON-like structure based on a given path.

        Args:
            json_content (dict): The JSON content to extract the value from.
            structure_string (str): A string representing the path to the desired value.
            expected_type (Type[Expected]): The type that the extracted value should be converted to.

        Raises:
        jmespath.exceptions.JMESPathError: If the JMESPath expression is invalid.

        Returns:
            Expected | None: The extracted value if it matches the expected type, otherwise None.
        """
        result = search(structure_string, json_content)
        return result if isinstance(result, expected_type) else None

    @exception_handler(BaseCVE.CVSSDict, BaseCVE.CVSSDict(baseScore=None, vectorString=""))
    def get_cvss(self) -> BaseCVE.CVSSDict: 

        cvss_dict = BaseCVE.CVSSDict(baseScore=None, vectorString="")

        if not self.published: return cvss_dict
        if (metrics := self._extract_value_from_json(self._details, self.cve_matrices_path_expression, dict)) is None: return cvss_dict

        keys_to_check = ['cvssMetricV4', 'cvssMetricV31', 'cvssMetricV3', 'cvssMetricV2']
        while keys_to_check:
            key = keys_to_check.pop(0)
            if (key in metrics.keys()):
                baseScore = self._extract_value_from_json(metrics, f"{key}[0].cvssData.baseScore", float)
                vectorString = self._extract_value_from_json(metrics, f"{key}[0].cvssData.vectorString", str)
                cvss_dict['baseScore'] = baseScore if baseScore is not None else None
                cvss_dict['vectorString'] = vectorString if vectorString is not None else ""
                break
        return cvss_dict

    @exception_handler(list, [])
    def get_cwe_ids(self) -> list[str]:
        cwe_ids = []
        if not self.published: return cwe_ids
        if not (weaknesses := self._extract_value_from_json(self._details, "vulnerabilities[0].cve.weaknesses", list)): return cwe_ids
        weaknesses : list[dict]
        for weakness in weaknesses:
            descriptions: list[dict] = weakness.get("description")
            cwe_id = [str(desc.get("value")) for desc in descriptions if desc.get("lang") == 'en']
            cwe_ids.extend(cwe_id)
        return list(set(cwe_ids))

    @exception_handler(list, [])
    def get_assets(self) -> list[dict]:
        if not self.published: return []
        expression = "vulnerabilities[0].cve.configurations[*].nodes[*].cpeMatch[*].criteria"
        if (criteria_list := self._extract_value_from_json(self._details, expression, list)) is None: return []
        criteria = [self._format_match_string(criteria) for criteria in list(collapse(criteria_list))]
        
        return criteria

    @exception_handler(dict, dict())
    def _format_match_string(self, criteria: str) -> dict:
        _criteria = criteria.split(':')
        return {
            "vendor": _criteria[3],
            "product": _criteria[4],
        }

    @exception_handler(str, "")
    def get_description(self) -> str:
        if not self.published: return ""
        if not (descriptions := self._extract_value_from_json(self._details, "vulnerabilities[0].cve.descriptions", list)): return ""
        descriptions: list[dict]
        description = [desc for desc in descriptions if desc.get('lang') == 'en']
        return description[0].get('value', '')

    @exception_handler(type(None), None)
    def get_epss(self) -> float | None:
        if not self.published: return None
        data = requests.get(f"{self.EPSS_API_BASE_URL}{self.cve_id}").json()
        sleep(3)
        if not (epss_score := self._extract_value_from_json(data, "data[0].epss", str)): return None
        return float(epss_score)

    @property
    def empty(self) -> bool:
        return False
    
    @property
    def published(self) -> bool:
        if hasattr(self, "_published") and self._published is not None: return self._published
        self._published = (
                (status := self._extract_value_from_json(self._details, "vulnerabilities[0].cve.vulnStatus", str)) 
                        is not None 
                            and 
                        status not in self.NOT_VALID_LIST
            )
        return self._published

class NullCVE(BaseCVE):

    def get_cvss(self) -> BaseCVE.CVSSDict:
        return BaseCVE.CVSSDict(baseScore=float("nan"), vectorString="")
    
    def get_cwe_ids(self) -> list[str]:
        return []

    def get_assets(self) -> list[dict]:
        return []

    def get_description(self) -> str:
        return ""

    def get_epss(self) -> float:
        return float("nan")

    @property
    def empty(self) -> bool:
        return True