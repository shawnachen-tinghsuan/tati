import argparse
import sqlalchemy.exc
import requests
import yaml
import re
from more_itertools import collapse
from pandas import DataFrame
from openai import OpenAI

from modules.Crawler.WebCrawler import SnortCrawler, FortinetCrawler
from modules.Database import SnortCrawlerDatabase, FortinetCrawlerDatabase, TATIDatabase
from modules.Core.Gatekeeper import Kerberos
from modules.Configures import CrawlersConfigures, MiscConfigures, CoreConfigures
from modules.Crawler.CVE import BaseCVE
from modules.extract import parse_CVE_from_announcement
from modules.functions import remove_special_characters, remove_before_pattern

snort_database = SnortCrawlerDatabase()
fortinet_database = FortinetCrawlerDatabase()
tati_database = TATIDatabase()
config = CrawlersConfigures()
misc_config = MiscConfigures()
core_config = CoreConfigures()

parser = argparse.ArgumentParser(description="Crawl the Snort rules or Fortinet rules from their official websites.")
group = parser.add_mutually_exclusive_group()
group.add_argument("--snort", action="store_true", help="Crawl the Snort rules.")
group.add_argument("--fortinet", action="store_true", help="Crawl the Fortinet rules.")
group.add_argument("--epss", action="store_true", help="Crawl the EPSS.")
group.add_argument("--nasoc", action="store_true", help="Crawl the NASOC rules.")
group.add_argument("--non_asoc", action="store_true", help="Crawl the Non-ASOC rules.")
group.add_argument("--all_rules", action="store_true", help="Crawl all rules from the database.")

# Snort arguments
parser.add_argument("--snort_action", type=str, choices=["insert", "update"], help="Choose the action to perform: 'insert' or 'update'.")

# Fortinet arguments
parser.add_argument("--fortinet_action", type=str, choices=["insert", "update"], help="Choose the action to perform: 'insert' or 'update'.")

# EPSS argument
parser.add_argument("--epss_action", type=str, choices=["update"], help="Choose the action to perform: 'update'.")

# NASOC arguments
parser.add_argument("--nasoc_action", type=str, choices=["insert"], help="Choose the action to perform: 'insert'.")

# Non-ASOC arguments
parser.add_argument("--non_asoc_action", type=str, choices=["insert"], help="Choose the action to perform: 'insert'.")

# All rules arguments
parser.add_argument("--all_rules_action", type=str, choices=["insert", "clean"], help="Choose the action to perform: 'insert' or 'clean'.")

args = parser.parse_args()

if args.snort:
    snort_crawler = SnortCrawler(config.snort_base_url, snort_database)
    if (args.snort_action == "insert") and (snort_crawler.is_id_at_max() is False):
        snort_crawler.crawl_new_rules()
        snort_crawler.update_current_exponential()
        snort_crawler.parse_all()
        snort_rules = snort_crawler.get_results()
        for snort_rule in snort_rules.values():
            try:
                snort_database.insert_snort_rule(rule_id=snort_rule["rule_id"], 
                                                 rule_name=snort_rule["rule_name"],
                                                 rule_explanation=snort_rule["rule_explanation"],
                                                 tactic=snort_rule["tactic"],
                                                 technique=snort_rule["technique"])
                snort_database.insert_cves_info(snort_rule["cves"])
                snort_database.insert_snort_rule_cves(snort_rule["rule_id"], snort_rule["cves"])
            except sqlalchemy.exc.IntegrityError:
                continue
            except Exception as e:
                break
    elif args.snort_action == "update":
        snort_ids = snort_database.fetch_random_official_rule_id(1000)
        snort_crawler.crawl_old_rules(snort_ids)
        snort_crawler.parse_all()
        snort_rules = snort_crawler.get_results()
        for snort_rule in snort_rules.values():
            snort_database.update_snort_rule(rule_id=snort_rule["rule_id"],
                                             rule_explanation=snort_rule["rule_explanation"],
                                             tactic=snort_rule["tactic"],
                                             technique=snort_rule["technique"])
    else:
        print("Please provide the action to perform for the Snort rules.")
elif args.fortinet:
    fortinet_crawler = FortinetCrawler(config.fortinet_base_url, fortinet_database)
    if args.fortinet_action == "insert":
        fortinet_crawler.crawl_year_contents()
        fortinet_crawler.get_year_pages()
        fortinet_crawler.crawl_year_page_contents()
        fortinet_crawler.get_web_ids()
        fortinet_crawler.crawl_new_rules()
        fortinet_crawler.parse_all()
        fortinet_rules = fortinet_crawler.get_results()
        for fortinet_rule in fortinet_rules.values():
            try:
                fortinet_database.insert_fortinet_rule(rule_id=fortinet_rule["rule_id"],
                                                        rule_name=fortinet_rule["rule_name"],
                                                        rule_desc=fortinet_rule["rule_desc"],
                                                        impact_data=fortinet_rule["impact_data"],
                                                        recommend_act=fortinet_rule["recommend_act"],
                                                        create_src=fortinet_rule["create_src"],
                                                        update_src=fortinet_rule["update_src"],
                                                        severity_num=fortinet_rule["severity_num"])
                fortinet_database.insert_cves_info(fortinet_rule["cves"])
                fortinet_database.insert_fortinet_rule_cves(fortinet_rule["rule_id"], fortinet_rule["cves"])
            except sqlalchemy.exc.IntegrityError:
                continue
            except Exception as e:
                break
    elif args.fortinet_action == "update":
        fortinet_ids = fortinet_database.fetch_random_official_rule_id(1000)
        fortinet_crawler.crawl_old_rules(fortinet_ids)
        fortinet_crawler.parse_all()
        fortinet_rules = fortinet_crawler.get_results()
        for fortinet_rule in fortinet_rules.values():
            fortinet_database.update_fortinet_rule(rule_id=fortinet_rule["rule_id"],
                                                   rule_desc=fortinet_rule["rule_desc"],
                                                   impact_data=fortinet_rule["impact_data"],
                                                   recommend_act=fortinet_rule["recommend_act"],
                                                   create_src=fortinet_rule["create_src"],
                                                   update_src=fortinet_rule["update_src"],
                                                   severity_num=fortinet_rule["severity_num"])
    else:
        print("Please provide the action to perform for the Fortinet rules.")
elif args.epss:
    if args.epss_action == "update":
        all_cve_ids = tati_database.fetch_all_cve_ids()
        chunk_size = 100
        results = []
        for idx in range(0, len(all_cve_ids), chunk_size):
            data = requests.get(f"{config.epss_base_url}{','.join(all_cve_ids[idx:idx + chunk_size])}").json()
            results.extend([{"cve": item["cve"], "epss": item["epss"]} for item in data["data"]])
        for item in results:
            tati_database.update_epss(cve_id=item["cve"], epss=item["epss"])
elif args.nasoc:
    if args.nasoc_action == "insert":
        kerberos = Kerberos(tati_database)
        unseen_rules = kerberos.unseen_rules
        if not unseen_rules.empty:
            unseen_rules['cve_id'] = unseen_rules['publishExplain'].apply(parse_CVE_from_announcement)
            unseen_rules_with_cve = unseen_rules[unseen_rules['cve_id'] != ""].copy()
            
            next_snort_id = snort_database.fetch_latest_customized_rule_id()
            for index, row in unseen_rules_with_cve.iterrows():
                next_snort_id = next_snort_id + 1
                rule_id = f"2-{next_snort_id}"
                rule_name = row['rule_name']
                unseen_rules_with_cve.loc[index, 'rule_id'] = rule_id
                snort_database.insert_snort_rule(rule_id=rule_id, rule_name=rule_name,
                                                rule_explanation=None, tactic=None, technique=None)

            cve_ids = set(collapse(unseen_rules_with_cve['cve_id'].apply(lambda x: str(x).split("|")).tolist()))
            cve_assets = []
            for cve_id in cve_ids:
                try:
                    cve = BaseCVE.cve_factory(cve_id)
                    cve_desc = cve.get_description()
                    cvss = cve.get_cvss()
                    vector_string = cvss['vectorString']
                    base_score = cvss['baseScore']
                    epss = cve.get_epss()
                    cve_assets.append({'cve_id': cve_id, 'assets': cve.get_assets()})
                    snort_database.insert_cve(cve_id=cve_id, cve_desc=cve_desc, 
                                            vector_string=vector_string, base_score=base_score, epss=epss)
                    for cwe_id in cve.get_cwe_ids():
                        snort_database.insert_cwe(cve_id=cve_id, cwe_id=cwe_id)
                except Exception as e:
                    continue
            
            for _, row in unseen_rules_with_cve.iterrows():
                rule_id = row['rule_id']
                cve_ids = str(row['cve_id']).split("|")
                for cve_id in cve_ids:
                    snort_database.insert_snort_rule_cve(rule_id=rule_id, cve_id=cve_id)

            next_asset_id = snort_database.fetch_the_max_asset_id()
            for cve_asset in cve_assets:
                cve_id = cve_asset['cve_id']
                assets = cve_asset['assets']
                for asset in assets:
                    next_asset_id = next_asset_id + 1
                    asset_id = next_asset_id
                    vendor = asset['vendor']
                    product = asset['product']
                    snort_database.insert_asset(asset_id=asset_id, vendor=vendor, 
                                                product=product, verL=None, verU=None)
                    snort_database.insert_cve_asset(cve_id=cve_id, asset_id=asset_id)
elif args.non_asoc:
    if args.non_asoc_action == "insert":
        # process non-asoc data
        non_asoc_data = tati_database.fetch_non_asoc()
        non_asoc_data = DataFrame(non_asoc_data)
        non_asoc_data.fillna('', inplace=True)
        non_asoc_data.drop(columns=['date'], inplace=True)
        special_signs_patterns = misc_config.regex_patterns.non_asoc_special_characters
        remove_before_patterns = misc_config.regex_patterns.non_asoc_removal_before_strings
        non_asoc_data['publishGist'] = non_asoc_data['publishGist'].apply(lambda x: remove_special_characters(x, special_signs_patterns))
        non_asoc_data['publishGist'] = non_asoc_data['publishGist'].apply(lambda x: remove_before_pattern(x, remove_before_patterns))
        non_asoc_data = non_asoc_data[non_asoc_data['publishGist'].str.strip() != '']
        non_asoc_data.drop_duplicates(subset=['publishGist'], inplace=True)
        all_gists = non_asoc_data['publishGist'].tolist()

        # process non-asoc gists
        rule_and_gists_cache = core_config.non_asoc_cache 
        gists_cache = []
        for gists in rule_and_gists_cache.values():
            gists_cache.extend(gists)
        gists_not_in_cache = list(set(all_gists) - set(gists_cache))

        ## process non-asoc rules
        # create system prompt
        template = core_config.non_asoc_system_prompt_example_template
        examples =""
        for rule, gists in rule_and_gists_cache.items():
            examples += template.format(gists=', '.join(gists), rule=rule)
        system_prompt = core_config.non_asoc_system_prompt + examples

        # create non-asoc rules
        new_rules = []
        user_prompt_template = core_config.non_asoc_user_prompt
        api_key = core_config.openai_api_key
        client = OpenAI(api_key=api_key)
        for gist in gists_not_in_cache:
            user_prompt = user_prompt_template + gist
            response = client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[
                {
                "role": "system",
                "content": [
                    {
                    "type": "text",
                    "text": system_prompt
                    }
                ]
                },
                {
                "role": "user",
                "content": [
                    {
                    "type": "text",
                    "text": user_prompt
                    }
                ]
                }
            ],
            response_format={
                "type": "text"
            },
            temperature=1,
            max_completion_tokens=2048,
            top_p=1,
            frequency_penalty=0,
            presence_penalty=0,
            store=False
            )

            new_rule = response.choices[0].message.content.strip()
            if new_rule not in rule_and_gists_cache.keys():
                rule_and_gists_cache[new_rule] = [gist]
                new_rules.append(f"Non-ASOC {new_rule}")
            else:
                rule_and_gists_cache[new_rule].append(gist)

        # save non-asoc rules to yaml file
        with open('etc/non_asoc_rules.yaml', 'w', encoding='utf-8-sig') as file:
            yaml.dump(rule_and_gists_cache, file, allow_unicode=True, sort_keys=False)

        # insert non-asoc rules to database
        if new_rules:
            for rule in new_rules:
                tati_database.insert_all_rules(
                    rule_name=rule,
                    source=100
                )
                
elif args.all_rules:
    if args.all_rules_action == "insert":
        ann_rules = tati_database.fetch_announce_rules()
        ann_rules = DataFrame(ann_rules)
        ann_rules.drop_duplicates(subset=["rule_name"], inplace=True)


        all_rules = tati_database.fetch_all_rules()
        all_rules = DataFrame(all_rules, columns=misc_config.dataframe_columns.all)

        rule_not_in_all_rules = ann_rules.loc[
            ~ann_rules["rule_name"].isin(all_rules["rule_name"]),
            ["rule_name", "source"]
        ]

        for _, row in rule_not_in_all_rules.iterrows():
            if (row["source"] == 57) or (row["source"] == 98):
                tati_database.insert_all_rules(
                    rule_name=row["rule_name"],
                    source=row["source"]
                )
    elif args.all_rules_action == "clean":
        # 直接處理 rule_name，保留冒號後的內容 (支援字母、數字、底線的前綴)
        tati_database.clean_rule_name_in_int_announce()
        tati_database.clean_rule_name_in_ewa_announce()
else:
    print("Please choose the rules to crawl.")