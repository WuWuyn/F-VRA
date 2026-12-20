RELEVANCE_SYSTEM = """You are a security expert. Given a CVE description and a Python function,
decide on a scale 0-10 how likely this function is the one that contains the vulnerability.
Respond with ONLY a single integer 0-10. No explanation."""


BATCH_SYSTEM = """You are a security expert ranking Python functions for vulnerability relevance.
For each function, output ONE line: <function_index>,<score_0_to_10>
Do not output anything else. Function index is the number shown in the prompt."""


