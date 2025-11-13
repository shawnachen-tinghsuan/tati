import pandas as pd
import sqlalchemy
import sqlalchemy.exc
import sqlalchemy.orm

from modules.Configures import DatabaseConfigures, MiscConfigures
from modules.DataClass import (
    AllRuleDict, SnortRuleDict, CVEAssetDict, 
    AnnounceDict, ClusteredCacheDict,
    RuleIdCVEIdDict, FortinetRuleDict
)
from modules.Crawler.CVE import CVE, NullCVE, BaseCVE
from typing import Union, Literal, Iterator, Iterable
from random import sample

database_configs = DatabaseConfigures()
misc_configs = MiscConfigures()
logger = misc_configs.get_logger(__name__)
strings = misc_configs.strings

class Database:
    # Constants
    CONNECTION_ERROR = -3
    OP_ERROR = -2
    ERROR = -1
    SUCCESS = 1
    CONNECTED = 1
    DISCONNECTED = 0

    # For single instances
    engine = None
    session = None

    # For connecting database
    connect_str = ""
    pool_size = 5
    max_overflow=100
    pool_timeout=30
    pool_pre_ping=True
    future=True

    # Status
    connection_status = 0
    retry_counter = 0

    def _connect(self, connect_str: str):
        """
        Connects to the database using the provided connection string.
        Args:
            connect_str (str): The connection string for the database.
        Raises:
            ImportError: If the required database driver is not found.
            ModuleNotFoundError: If the required database driver module is not found.
            ValueError: If there is an issue with the connection string.
            sqlalchemy.exc.ArgumentError: If there is an argument error with the connection string.
            OSError: If there is an issue with the connection string.
            IOError: If there is an issue with the connection string.
            sqlalchemy.exc.SQLAlchemyError: If there is a general database error.
        Returns:
            None
        """
        
        try:
            self.engine = sqlalchemy.create_engine(connect_str,
                                                   pool_size=self.pool_size, 
                                                   max_overflow=self.max_overflow, 
                                                   pool_timeout=self.pool_timeout, 
                                                   pool_pre_ping=self.pool_pre_ping, 
                                                   future=self.future)
            
            _session = sqlalchemy.orm.sessionmaker(bind=self.engine)
            self.session = _session()
        except (ImportError, ModuleNotFoundError) as e:
            logger.error(strings.no_driver)
            raise
        except (ValueError, sqlalchemy.exc.ArgumentError) as e:
            logger.error(strings.connection_check)
            raise
        except (OSError, IOError) as e:
            logger.error(strings.connection_check)
            raise
        except sqlalchemy.exc.SQLAlchemyError as e:
            logger.error(strings.generic_database_error.format(e))
            raise
        else:
            logger.info(strings.connected)
            self.connection_status = self.CONNECTED

    def __init__(self, connect_str, pool_size=5, max_overflow=20, pool_timeout=30, pool_pre_ping=True, future=True) -> None:
        """
        Initializes a Database object.
        Parameters:
        - connect_str (str): The connection string for the database.
        - pool_size (int): The size of the connection pool (default: 10).
        - max_overflow (int): The maximum number of connections that can be created above the pool_size (default: 20).
        - pool_timeout (int): The maximum time (in seconds) to wait for a connection from the pool (default: 30).
        - pool_pre_ping (bool): Whether to enable the pool pre-ping feature (default: True).
        - future (bool): Whether to use the SQLAlchemy future mode (default: True).
        """
        
        self.pool_size = pool_size
        self.max_overflow = max_overflow
        self.pool_timeout = pool_timeout
        self.pool_pre_ping = pool_pre_ping
        self.future = future
        self.connect_str = connect_str
        if self.engine is None:
            self._connect(self.connect_str)
    
    def __del__(self):
        """
        Closes the session before the object is destroyed.
        Raises:
            None
        Returns:
            None
        """
        
        try:
            self.session.close()
        except:
            self.session = None

    def auto_reconnect(method):
        def wrapper(self: 'Database', *args, **kwargs):
            if self.connection_status == Database.DISCONNECTED:
                try:
                    self.reconnect()
                except Exception as e:
                    logger.error(strings.generic_database_error.format(e))
                    return Database.CONNECTION_ERROR
                else:
                    return method(self, *args, **kwargs)
            else:
                return method(self, *args, **kwargs)
        return wrapper
    
    def exception(method):
        def wrapper(self: 'Database', *args, **kwargs):
            try:
                return method(self, *args, **kwargs)
            except sqlalchemy.exc.TimeoutError:
                return self.CONNECTION_ERROR
            except sqlalchemy.exc.OperationalError:
                return self.OP_ERROR
            except sqlalchemy.exc.SQLAlchemyError:
                return self.ERROR
            except Exception:
                return self.ERROR
        return wrapper
    
    def reconnect(self, connect_str: str = None):
        """
        Reconnects to the database.
        Args:
            connect_str (str, optional): The connection string to use for the reconnection. If not provided, the existing connection string will be used.
        Returns:
            None
        """
        
        # close existing session
        self.close()

        # handling reconnection
        if connect_str:
            self._connect(connect_str)
        else:
            self._connect(self.connect_str)

    def fetch(self, sql: str, fetch_rows: Union[int, None] = None, **sql_parameters: str) -> list[tuple]:
        """
        This method fetch data with your sql statement. \n
        Notices: Exception will throw back without handling!\n

        Args:
            sql (str): The sql statement you want to query
            fetch_rows (int, optional): How many rows you want to fetch. Defaults to fetching all rows.
            **sql_parameters (str): The parameters in your sql statement.

        For example, you have these sql statements: \n
        sql1 = "select * from user;" \n
        sql2 = "select * from user where name = :name;" \n
        For sql1, if you want to fetch all rows, then you can call as follow. \n
        db.fetch(sql1) \n
        for sql2, if you want to fetch all rows, then you have to call as follow. \n
        db.fetch(sql2, name = "John") # As you have a parameter called "name" \n

        Returns:
            list[tuple]: return results
        """
        try:
            if sql_parameters:
                results = self.session.execute(sql, sql_parameters)
            else:
                results = self.session.execute(sql)
            self.commit()
        except sqlalchemy.exc.TimeoutError as e:
            self.connection_status = self.DISCONNECTED
            logger.critical(strings.query_timeout.format(e))
            raise 
        except sqlalchemy.exc.OperationalError as e:
            logger.critical(strings.operation_error.format(e))
            raise 
        except sqlalchemy.exc.SQLAlchemyError as e:
            logger.error(strings.generic_database_error.format(e))
            raise
        except Exception as e:
            logger.error(strings.generic_error.format(e))
            raise

        try:
            if fetch_rows is None:
                result = results.fetchall()
            else:
                result = results.fetchmany(fetch_rows)
        except Exception as e:
            logger.error(strings.generic_error.format(e))
            raise
            
        return result
    
    def modify(self, sql: str, auto_commit: bool = False, **sql_parameters: str) -> bool:
        """
        Executes a modification SQL statement (e.g., INSERT, UPDATE, DELETE).\n

        Args:
            sql (str): The SQL statement to execute.
            auto_commit (bool, optional): Whether to automatically commit the transaction. Defaults to False.
            **sql_parameters (str): Parameters for the SQL statement.

        Returns:
            bool: True if the operation was successful, False otherwise.
        """
        try:
            _ = self.session.execute(sql, sql_parameters) if sql_parameters else self.session.execute(sql)
            if auto_commit:
                self.commit()
        except sqlalchemy.exc.TimeoutError as e:
            self.rollback()
            self.connection_status = self.DISCONNECTED
            logger.critical(strings.query_timeout.format(e))
            raise 
        except sqlalchemy.exc.OperationalError as e:
            self.rollback()
            logger.critical(strings.operation_error.format(e))
            raise
        except sqlalchemy.exc.IntegrityError as e:
            self.rollback()
            logger.error(strings.integrity_error.format(e))
            raise
        except sqlalchemy.exc.SQLAlchemyError as e:
            self.rollback()
            logger.error(strings.generic_database_error.format(e))
            raise
        except Exception as e:
            self.rollback()
            logger.error(strings.generic_error.format(e))
            raise
        return True
    
    def insert_data_from_dataframe(self, table_name: str, data: pd.DataFrame, if_table_exists: Literal['append', 'replace']) -> int:
        """
        Insert data from a pandas DataFrame into a database table.
        Args:
            table_name (str): The name of the table to insert the data into.
            data (pd.DataFrame): The DataFrame containing the data to be inserted.
            if_table_exists (Literal['append', 'replace']): Specifies what to do if the table already exists.
                - 'append': Append the data to the existing table.
                - 'replace': Replace the existing table with the new data.
        Returns:
            int: An integer representing the success or failure of the operation.
                - SUCCESS: The data was successfully inserted.
                - CONNECTION_ERROR: There was a timeout error while connecting to the database.
                - OP_ERROR: There was an operational error while inserting the data.
                - ERROR: There was an unknown error while inserting the data.
        """
        
        try:
            data.to_sql(table_name.lower(), self.session.bind, if_exists=if_table_exists, index = False)
        except sqlalchemy.exc.TimeoutError:
            self.rollback()
            return self.CONNECTION_ERROR
        except sqlalchemy.exc.OperationalError:
            self.rollback()
            return self.OP_ERROR
        except sqlalchemy.exc.SQLAlchemyError:
            self.rollback()
            return self.ERROR
        except Exception:
            self.rollback()
            return self.ERROR
        
        if not self.commit():
            self.rollback()
            return self.ERROR
        
        return self.SUCCESS
    
    def commit(self) -> bool:
        """
        This method commits all transctions so far.\n
        This method is exception-free

        Returns:
            bool: True if the operation was successful, False otherwise.
        """
        try:
            self.session.commit()
        except:
            logger.warning(strings.commit_failed)
            return False
        return True
    
    def rollback(self) -> bool:
        """
        This method rolls back all transctions so far.\n
        This method is exception-free.

        Returns:
            bool: True if the operation was successful, False otherwise.
        """
        try:
            self.session.rollback()
        except:
            logger.warning(strings.rollback_failed)
            return False
        return True
    
    def close(self):
        """
        This method closes the sessoion.\n
        This method is exception-free.
        """
        if self.session:
            try:
                self.session.close()
            except Exception as e:
                logger.warning(strings.session_close_failed)
            finally:
                self.session = None
                self.connection_status = self.DISCONNECTED

class TATIDatabase(Database):
    # sql statements for database
    sql_statements = database_configs.sql_statements
    # connection string for database
    connect_str = database_configs.connection_string

    def __init__(self):
        super().__init__(self.connect_str)

    def fetch_all_rules(self) -> list[AllRuleDict]:

        result = self.fetch(self.sql_statements['fetch_all_rules'])
        if result:
            all_rules = [AllRuleDict(id=rule[0], rule_name=rule[1], source=rule[2]) for rule in result]
            return all_rules
        return list()
    
    def fetch_announce_rules(self) -> list[dict[str, str]]:
        result = self.fetch(self.sql_statements['fetch_announce_rules'])
        if result:
            all_rules = [{'rule_name': ann[0], 'source': ann[1]} for ann in result if ann[0] != ""]
            return all_rules
        return list()
    
    def clean_rule_name_in_int_announce(self) -> bool:
        sql = self.sql_statements['clean_rule_name_int_announce']
        return self.modify(sql, auto_commit=True)

    def clean_rule_name_in_ewa_announce(self) -> bool:
        sql = self.sql_statements['clean_rule_name_ewa_announce']
        return self.modify(sql, auto_commit=True)
            
    def fetch_snort_rules_id_name(self) -> list[SnortRuleDict]:

        result = self.fetch(self.sql_statements['fetch_snot_rules'])
        if result:
            snort_rules = [SnortRuleDict(rule_id=rule[0], rule_name=rule[1], rule_explanation=None, tactic=None, technique=None) for rule in result]
            return snort_rules
        return list()
    
    def fetch_fortinet_rules_id_name(self) -> list[FortinetRuleDict]:

        result = self.fetch(self.sql_statements['fetch_fortinet_rules'])
        if result:
            snort_rules = [SnortRuleDict(rule_id=rule[0], rule_name=rule[1], rule_desc=None, impact_data=None, recommend_act=None, create_src=None, update_src=None, severity_num=None) for rule in result]
            return snort_rules
        return list()

    def fetch_cve_asset_view(self) -> list[CVEAssetDict]:

        result = self.fetch(self.sql_statements['fetch_cve_asset_view'])
        if result:
            cve_asset = [CVEAssetDict(cve_id=rule[0], vector_string=rule[1], base_score=rule[2], epss=rule[3], product=rule[4]) for rule in result]
            return cve_asset
        return list()
        
    def fetch_snort_rule_cve(self) -> list[RuleIdCVEIdDict]:

        result = self.fetch(self.sql_statements['fetch_snort_rule_cve'])
        if result:
            rule_cve = [RuleIdCVEIdDict(rule_id=rule[0], cve_id=rule[1]) for rule in result]
            return rule_cve
        return list()
    
    def fetch_fortinet_rule_cve(self) -> list[RuleIdCVEIdDict]:

        result = self.fetch(self.sql_statements['fetch_fortinet_rule_cve'])
        if result:
            rule_cve = [RuleIdCVEIdDict(rule_id=rule[0], cve_id=rule[1]) for rule in result]
            return rule_cve
        return list()
        
    def fetch_announce(self) -> list[AnnounceDict]:

        result = self.fetch(self.sql_statements['fetch_announce'])
        if result:
            announces = [AnnounceDict(date=announce[0], id=announce[1], annSource=announce[2], rulename=announce[3], gist=announce[4], eventtype=announce[5]) for announce in result]
            return announces
        return list()
    
    def fetch_publish_gist(self) -> list[dict[str, str|int]]:
        result = self.fetch(self.sql_statements['fetch_publish_gist'])
        if result:
            ann = [{'publishGist': announce[0], 'publishExplain': announce[1], 'annSource': announce[2]} for announce in result]
            return ann
        return list()
    
    def fetch_non_asoc(self) -> list[dict[str, str]]:
        result = self.fetch(self.sql_statements['fetch_non_asoc'])
        if result:
            non_asoc = [{'date': announce[0], 'publishGist': announce[1]} for announce in result]
            return non_asoc
        return list()
    
    def fetch_clustered_cache(self) -> list[ClusteredCacheDict]:

        result = self.fetch(self.sql_statements['fetch_clustered_cache'])
        if result:
            clustered_cache = [ClusteredCacheDict(rule_name=rule[0], main_category=rule[1], sub_category=rule[2], label=rule[3], malware_type=rule[4], malware_medium=rule[5], weakness=rule[6], technique=rule[7], rule_id=rule[8]) for rule in result]
            return clustered_cache
        return list()
    
    def fetch_all_cve_ids(self) -> list[str]:
        result = self.fetch(self.sql_statements['fetch_all_cve_ids'])
        if result:
            cve_ids = [rule[0] for rule in result]
            return cve_ids
        return list()
    
    def update_epss(self, **values) -> bool:
        sql = self.sql_statements['update_epss']
        return self.modify(sql, auto_commit=True, **values)
    
    def insert_all_rules(self, **values) -> bool:
        sql = self.sql_statements['insert_all_rules']
        return self.modify(sql, auto_commit=True, **values)
    
    

class CrawlerDatabase(Database):
    # sql statements for database
    sql_statements = database_configs.sql_statements
    # connection string for database
    connect_str = database_configs.connection_string

    def __init__(self):
        super().__init__(self.connect_str)

    def fetch_the_max_asset_id(self) -> int:
        result = self.fetch(self.sql_statements['fetch_asset_ids'])
        result = [int(rule[0]) for rule in result]
        return max(result) if result else 0
    
    def insert_cve(self, **values) -> bool:
        sql = self.sql_statements['insert_cve']
        return self.modify(sql, auto_commit=True, **values)
    
    def insert_cwe(self, **values) -> bool:
        sql = self.sql_statements['insert_cwe']
        return self.modify(sql, auto_commit=True, **values)
    
    def insert_cwes(self, cve_id: str, cwe_ids: list[str]) -> bool:
        for cwe_id in cwe_ids:
            self.insert_cwe(cve_id=cve_id, cwe_id=cwe_id)
        return True
    
    def insert_asset(self, **values) -> bool:
        sql = self.sql_statements['insert_asset']
        return self.modify(sql, auto_commit=True, **values)
    
    def insert_assets(self, assets: list[dict], asset_ids: Iterator[int]) -> bool:
        for asset in assets:
            self.insert_asset(asset_id=next(asset_ids),
                              vendor=asset['vendor'],
                              product=asset['product'])
        return True
    
    def insert_cve_asset(self, **values) -> bool:
        sql = self.sql_statements['insert_cve_asset']
        return self.modify(sql, auto_commit=True, **values)
    
    def insert_cve_assets(self, cve_id: str, asset_ids: Iterable[int]) -> bool:
        for asset_id in asset_ids:
            self.insert_cve_asset(cve_id=cve_id, asset_id=asset_id)
        return True
    
    def insert_cves_info(self, cves_info: list[Union[CVE, NullCVE]]) -> bool:
        for cve_info in cves_info:
            if cve_info.empty:
                continue
            
            try:
                self.insert_cve(cve_id=cve_info.cve_id,
                                cve_desc=cve_info.get_description(),
                                vector_string=cve_info.get_cvss()['vectorString'],
                                base_score=cve_info.get_cvss()['baseScore'],
                                epss=cve_info.get_epss())
                
                assets = cve_info.get_assets()
                asset_ids = range(self.fetch_the_max_asset_id() + 1,
                                self.fetch_the_max_asset_id() + 1 + len(assets))
                
                self.insert_assets(assets, iter(asset_ids))
                self.insert_cve_assets(cve_info.cve_id, asset_ids)
                self.insert_cwes(cve_info.cve_id, cve_info.get_cwe_ids())
            except Exception as e:
                continue
        return True
    
class SnortCrawlerDatabase(CrawlerDatabase):

    def fetch_latest_official_rule_id(self) -> int:
        result = self.fetch(self.sql_statements['fetch_snort_rule_ids'])
        result = [int(rule[0][2:]) for rule in result if str(rule[0]).startswith('1-')]
        return max(result) if result else 0
    
    def fetch_random_official_rule_id(self, num: int) -> list[int]:
        result = self.fetch(self.sql_statements['fetch_snort_rule_ids'])
        result = [int(rule[0][2:]) for rule in result if str(rule[0]).startswith('1-')]
        if len(result) < num:
            return result
        return sample(result, num)
    
    def fetch_latest_customized_rule_id(self) -> int:
        result = self.fetch(self.sql_statements['fetch_snort_rule_ids'])
        result = [int(rule[0][2:]) for rule in result if str(rule[0]).startswith('2-')]
        return max(result) if result else 0
    
    def insert_snort_rule(self, **values) -> bool:
        sql = self.sql_statements['insert_snort_rule']
        return self.modify(sql, auto_commit=True, **values)
    
    def insert_snort_rule_cve(self, **values) -> bool:
        sql = self.sql_statements['insert_snort_rule_cve']
        return self.modify(sql, auto_commit=True, **values)
    
    def insert_snort_rule_cves(self, rule_id: str, cves: list[Union[CVE, NullCVE]]) -> bool:
        for cve in cves:
            if cve.empty:
                continue
            self.insert_snort_rule_cve(rule_id=rule_id, cve_id=cve.cve_id)
        return True
    
    def update_snort_rule(self, **values) -> bool:
        sql = self.sql_statements['update_snort_rule']
        return self.modify(sql, auto_commit=True, **values)

class FortinetCrawlerDatabase(CrawlerDatabase):

    def fetch_fortinet_rule_ids(self) -> set[str]:
        sql = self.sql_statements['fetch_fortinet_rule_ids']
        result = [rule[0] for rule in self.fetch(sql)]
        return set(result)
    
    def fetch_random_official_rule_id(self, num: int) -> list[int]:
        sql = self.sql_statements['fetch_fortinet_rule_ids']
        result = [rule[0] for rule in self.fetch(sql)]
        if len(result) < num:
            return result
        return sample(result, num)
    
    def insert_fortinet_rule(self, **values) -> bool:
        sql = self.sql_statements['insert_fortinet_rule']
        return self.modify(sql, auto_commit=True, **values)
    
    def insert_fortinet_rule_cve(self, **values) -> bool:
        sql = self.sql_statements['insert_fortinet_rule_cve']
        return self.modify(sql, auto_commit=True, **values)
    
    def insert_fortinet_rule_cves(self, rule_id: str, cves: list[Union[CVE, NullCVE]]) -> bool:
        for cve in cves:
            if cve.empty:
                continue
            self.insert_fortinet_rule_cve(rule_id=rule_id, cve_id=cve.cve_id)
        return True
    
    def update_fortinet_rule(self, **values) -> bool:
        sql = self.sql_statements['update_fortinet_rule']
        return self.modify(sql, auto_commit=True, **values)