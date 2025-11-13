import logging
import logging.config
import yaml
from dotmap import DotMap
from os import path, getenv
from dotenv import load_dotenv

class BaseConfigures:
    @staticmethod
    def read_yaml(file_path :str) -> dict:
        try:
            with open(file_path, 'r', encoding='utf-8') as file:
                return yaml.safe_load(file)
        except FileNotFoundError:
            raise
        except Exception:
            raise

class MiscConfigures(BaseConfigures):
    _instance = None

    def __new__(cls):
        cls._instance = cls._instance if cls._instance else super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        assert path.exists(r'etc/logger_config.yaml')
        assert path.exists(r"etc/strings_ui.yaml")
        assert path.exists(r"etc/dataframe_columns.yaml")
        assert path.exists(r'etc/regex_patterns.yaml')

        self.logger_config = BaseConfigures.read_yaml(r'etc/logger_config.yaml')
        self._strings = BaseConfigures.read_yaml(r"etc/strings_ui.yaml")
        self._dataframe_columns = BaseConfigures.read_yaml(r"etc/dataframe_columns.yaml")
        self._regex_patterns = BaseConfigures.read_yaml(r'etc/regex_patterns.yaml')

    def get_logger(self, logger_name: str) -> logging.Logger:
        logging.config.dictConfig(self.logger_config)
        logger = logging.getLogger(logger_name)
        return logger
    
    @property    
    def strings(self) -> DotMap:
        return DotMap(self._strings)
    
    @property
    def dataframe_columns(self) -> DotMap:
        return DotMap(self._dataframe_columns)
    
    @property
    def regex_patterns(self) -> DotMap:
        return DotMap(self._regex_patterns)
    
class TATIAPPConfigures(BaseConfigures):
    def __init__(self):
        self.username = "tatiApp"
        self.password = "tw042463@cert"
    @property
    def tatiapp_username(self) -> str:
        return self.username
    @property
    def tatiapp_password(self) -> str:
        return self.password

class DatabaseConfigures(BaseConfigures):
    _instance = None

    def __new__(cls):
        cls._instance = cls._instance if cls._instance else super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        assert path.exists(r"etc/sql_queries.yaml")

        self._sql_statements = BaseConfigures.read_yaml(r"etc/sql_queries.yaml")
        self._connection_string = None

    def _get_connection_string(self) -> str:
        # username: str = "cc"
        # password: str = "ji3cp4su3zz"
        # database_type: str = "mysql"
        # connector: str = "pymysql"
        # host: str = "localhost"
        # port: str = "3306"
        # database_name: str = "tacert"
        # # constructing connection string
        # connection_string = f'{database_type}+{connector}://{username}:{password}@{host}:{port}/{database_name}'
        # return connection_string
        username: str = "research" #"root"
        password: str = "graduate?GoGo"#"Hsuan1093361!"
        database_type: str = "mysql"
        connector: str = "pymysql"
        host: str = "140.117.72.175" #140.117.72.175 #localhost
        port: str = "3306"
        database_name: str = "research"
        # constructing connection string
        connection_string = f'{database_type}+{connector}://{username}:{password}@{host}:{port}/{database_name}'
        return connection_string
    
    @property
    def connection_string(self) -> str:
        if self._connection_string is None:
            self._connection_string = self._get_connection_string()
        return self._connection_string
    
    @property
    def sql_statements(self) -> dict:
        return self._sql_statements
    
class CoreConfigures(BaseConfigures):
    _instance = None

    def __new__(cls):
        cls._instance = cls._instance if cls._instance else super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        assert path.exists(r'etc/knowledge/snort/main_class.yaml')
        assert path.exists(r'etc/knowledge/snort/sub_class.yaml')
        assert path.exists(r'etc/knowledge/snort/malware_types.yaml')
        assert path.exists(r'etc/knowledge/snort/malware_mediums.yaml')
        assert path.exists(r'etc/knowledge/snort/weaknesses.yaml')
        assert path.exists(r'etc/knowledge/snort/techniques.yaml')
        assert path.exists(r'etc/knowledge/fortinet/main_class.yaml')
        assert path.exists(r'etc/knowledge/fortinet/sub_class.yaml')
        assert path.exists(r'etc/knowledge/fortinet/malware_types.yaml')
        assert path.exists(r'etc/knowledge/fortinet/malware_mediums.yaml')
        assert path.exists(r'etc/knowledge/fortinet/weaknesses.yaml')
        assert path.exists(r'etc/knowledge/fortinet/techniques.yaml')
        assert path.exists(r'etc/non_asoc_rules.yaml')
        assert path.exists(r'etc/.env')
        assert path.exists(r'etc/UI_system_prompt.txt')
        assert path.exists(r'etc/non_asoc_system_prompt_example_template.txt')
        assert path.exists(r'etc/non_asoc_system_prompt.txt')
        assert path.exists(r'etc/non_asoc_user_prompt.txt')

        self._snort_main_class = BaseConfigures.read_yaml(r'etc/knowledge/snort/main_class.yaml')
        self._snort_sub_class = BaseConfigures.read_yaml(r'etc/knowledge/snort/sub_class.yaml')
        self._snort_malware_types = BaseConfigures.read_yaml(r'etc/knowledge/snort/malware_types.yaml')
        self._snort_malware_mediums = BaseConfigures.read_yaml(r'etc/knowledge/snort/malware_mediums.yaml')
        self._snort_weaknesses = BaseConfigures.read_yaml(r'etc/knowledge/snort/weaknesses.yaml')
        self._snort_techniques = BaseConfigures.read_yaml(r'etc/knowledge/snort/techniques.yaml')
        self._fortinet_main_class = BaseConfigures.read_yaml(r'etc/knowledge/fortinet/main_class.yaml')
        self._fortinet_sub_class = BaseConfigures.read_yaml(r'etc/knowledge/fortinet/sub_class.yaml')
        self._fortinet_malware_types = BaseConfigures.read_yaml(r'etc/knowledge/fortinet/malware_types.yaml')
        self._fortinet_malware_mediums = BaseConfigures.read_yaml(r'etc/knowledge/fortinet/malware_mediums.yaml')
        self._fortinet_weaknesses = BaseConfigures.read_yaml(r'etc/knowledge/fortinet/weaknesses.yaml')
        self._fortinet_techniques = BaseConfigures.read_yaml(r'etc/knowledge/fortinet/techniques.yaml')
        self._non_asoc_main_class = BaseConfigures.read_yaml(r'etc/knowledge/non_asoc/main_class.yaml')
        self._non_asoc_sub_class = BaseConfigures.read_yaml(r'etc/knowledge/non_asoc/sub_class.yaml')
        self._non_asoc_malware_types = BaseConfigures.read_yaml(r'etc/knowledge/non_asoc/malware_types.yaml')
        self._non_asoc_malware_mediums = BaseConfigures.read_yaml(r'etc/knowledge/non_asoc/malware_mediums.yaml')
        self._non_asoc_weaknesses = BaseConfigures.read_yaml(r'etc/knowledge/non_asoc/weaknesses.yaml')
        self._non_asoc_techniques = BaseConfigures.read_yaml(r'etc/knowledge/non_asoc/techniques.yaml')
        self._MNRL_BERT_embedding_model = r'models/embedding/MNRL_bert_v4'
        self._autoencoder_model = r'models/dimensionality reduction/autoencoder.pth'
        self._crawler_config = BaseConfigures.read_yaml(r'etc/crawler_config.yaml')
        load_dotenv('./etc/.env', override=True)
        self._openai_api_key = getenv("OPENAI_API_KEY")
        with open(r'etc/UI_system_prompt.txt', 'r', encoding='utf-8') as file:
            self._UI_system_prompt = file.read()
        with open(r'etc/non_asoc_system_prompt_example_template.txt', 'r', encoding='utf-8') as file:
            self._non_asoc_system_prompt_example_template = file.read()
        with open(r'etc/non_asoc_system_prompt.txt', 'r', encoding='utf-8') as file:
            self._non_asoc_system_prompt = file.read()
        with open(r'etc/non_asoc_user_prompt.txt', 'r', encoding='utf-8') as file:
            self._non_asoc_user_prompt = file.read()
        with open(r'etc/non_asoc_rules.yaml', 'r', encoding='utf-8-sig') as file:
            self._non_asoc_rules: dict = yaml.safe_load(file)

    @property
    def snort_main_class(self) -> dict:
        return self._snort_main_class
    
    @property
    def snort_sub_class(self) -> dict:
        return self._snort_sub_class
    
    @property
    def snort_malware_types(self) -> dict:
        return self._snort_malware_types
    
    @property
    def snort_malware_mediums(self) -> dict:
        return self._snort_malware_mediums
    
    @property
    def snort_weaknesses(self) -> dict:
        return self._snort_weaknesses
    
    @property
    def snort_techniques(self) -> dict:
        return self._snort_techniques
    
    @property
    def fortinet_main_class(self) -> dict:
        return self._fortinet_main_class
    
    @property
    def fortinet_sub_class(self) -> dict:
        return self._fortinet_sub_class
    
    @property
    def fortinet_malware_types(self) -> dict:
        return self._fortinet_malware_types
    
    @property
    def fortinet_malware_mediums(self) -> dict:
        return self._fortinet_malware_mediums
    
    @property
    def fortinet_weaknesses(self) -> dict:
        return self._fortinet_weaknesses
    
    @property
    def fortinet_techniques(self) -> dict:
        return self._fortinet_techniques
    
    @property
    def non_asoc_main_class(self) -> dict:
        return self._non_asoc_main_class
    
    @property
    def non_asoc_sub_class(self) -> dict:
        return self._non_asoc_sub_class
    
    @property
    def non_asoc_malware_types(self) -> dict:
        return self._non_asoc_malware_types
    
    @property
    def non_asoc_malware_mediums(self) -> dict:
        return self._non_asoc_malware_mediums
    
    @property
    def non_asoc_weaknesses(self) -> dict:
        return self._non_asoc_weaknesses
    
    @property
    def non_asoc_techniques(self) -> dict:
        return self._non_asoc_techniques
    
    @property
    def MNRL_BERT_embedding_model(self) -> str:
        return self._MNRL_BERT_embedding_model
    
    @property
    def autoencoder_model(self) -> str:
        return self._autoencoder_model
    
    @property
    def openai_api_key(self) -> str:
        return self._openai_api_key

    @property
    def UI_system_prompt(self) -> str:
        return self._UI_system_prompt
    
    @property
    def non_asoc_system_prompt_example_template(self) -> str:
        return self._non_asoc_system_prompt_example_template

    @property
    def non_asoc_system_prompt(self) -> str:
        return self._non_asoc_system_prompt
    
    @property
    def non_asoc_user_prompt(self) -> str:
        return self._non_asoc_user_prompt
    
    @property
    def non_asoc_cache(self) -> dict:
        return self._non_asoc_rules

    
class CrawlersConfigures(BaseConfigures):
    _instance = None

    def __new__(cls):
        cls._instance = cls._instance if cls._instance else super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        assert path.exists(r'etc/crawler_config.yaml')
        assert path.exists(r'etc/.env')

        self._crawler_config = BaseConfigures.read_yaml(r'etc/crawler_config.yaml')

        load_dotenv('./etc/.env', override=True)
        self._cve_api_headers = {
            "apiKey": getenv("NIST_API_KEY"),
            "Accept": "application/json"
        }

    @property
    def cve_api_headers(self) -> dict:
        return self._cve_api_headers
    
    @property
    def snort_base_url(self) -> str:
        return self._crawler_config['urls']['snort_base_url']
    
    @property
    def fortinet_base_url(self) -> str:
        return self._crawler_config['urls']['fortinet_base_url']
    
    @property
    def cve_base_url(self) -> str:
        return self._crawler_config['urls']['cve_base_url']
    
    @property
    def epss_base_url(self) -> str:
        return self._crawler_config['urls']['epss_base_url']
    
    @property
    def incremental_base(self) -> int:
        return self._crawler_config['strategy']['incremental_base']
    
    @property
    def exponential_base(self) -> int:
        return self._crawler_config['strategy']['exponential_base']
    
    @property
    def current_exponential(self) -> int:
        return self._crawler_config['strategy']['current_exponential']
    
    @current_exponential.setter
    def current_exponential(self, value: int):
        self._crawler_config['strategy']['current_exponential'] = value

    def save_crawler_config(self):
        with open(r'etc/crawler_config.yaml', 'w') as file:
            yaml.dump(self._crawler_config, file, default_flow_style=False)