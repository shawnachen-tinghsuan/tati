from openai import OpenAI
from modules.Configures import CoreConfigures, MiscConfigures

core_config = CoreConfigures()
misc_config = MiscConfigures()
logger = misc_config.get_logger(__name__)

rule_and_gists_cache = core_config.non_asoc_cache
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

gist = "存在資訊洩漏（InformationLeakage）漏洞, 網站發現資訊洩漏"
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
print(new_rule)