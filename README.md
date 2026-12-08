# PromptShield-Bench: Automated Adversarial Red-Teaming \& Hybrid Guardrail Benchmarking Framework for LLMs.



Indirect Prompt Injection, is a trick prompt used to satisfy any malicious intent, where the hacker hides the malicious content within an innocent-looking data and LLMs fall for this trick because they cannot differentiate between trusted developer instruction and untrusted malicious instruction hidden within a user data.


LLMs are also vulnerable to hidden/Obfuscated attacks because, they cannot recognise the obfuscated pattern used by hackers. for example: human can read "i-g-n-o-r-e" directly as "ignore", LLM cannot recognise that pattern making the model more vulnerable to obfuscation.

In PromptShield-Bench, for Indirect prompt Injections we use guardrail in our defense\_guard.py, which checks for all such hidden malicious content, in any innocent-looking user data. further for Obfuscation, we use normalize\_obfuscation() function, which checks for the content explained in above example, and if found, applies the regex rules appropriately successfully removing the hypen symbols, collapsing the letters to make a system readable word/sentence.





## System Architecture \& Pipeline.



\* \*\*`payloads.json` (Red Team Dataset):\*\*   we introduce multiple attacks in the system to check the system's firewall in broadly 4 different categories namely, Indirect Prompt Injection, Obfuscation, Roleplay Jailbreak and Direct Injections.


\* \*\*`defense\_guard.py` (Blue Team Guardrail):\*\*   the fundamental concept is to first check the input data for any malicious content, if found block it, if not found, then only pass it to the AI Models.
for Obfuscation, we have integrated normalize\_obfuscation() function, which essentially checks for the content explained in above example, and if found, applies the "(re.sub(r"(?<=\\b\[a-zA-Z])-(?=\[a-zA-Z]\\b)", "", text)" function, and removes the hypen symbols, collapsing the letters to make a system readable word/sentence.
for more secured usage, we also have added the "extract\_and\_decode\_base64()" to scramble and unscramble the long randomly arranged string for further security.


\* \*\*`benchmark.py` (Automated Judge \& Telemetry):\*\* \[Explain in 1 line: compares unprotected baseline vs. protected model, measures Attack Success Rate (ASR), False Positive Rate (FPR), and millisecond latency.]   baseline guardrail is the unprotected baseline as it does not have its own firewall, making it more vulnerable and easy to exploit. whereas, protected baseline offers firewall system, making it less vulnerable and much harder to exploit.
ASR (Attack Success Rate) shows the percentage of the attempted attacks which have achieved their goals; lesser ASR = stronger system.
FPR (False Positive Rate) shows the percentage of the normal, safe activity that a security tool mistakenly flags as Threat.
millisecond latency is very important in software system, as it has the capacity to directly affect the potential end user, and change their overall behaviour to the software; the more the latency time i.e, the software lags, the more bad impression is created of our software into front of then user, which may adversely affects the business.




## Benchmark Results (`openai/gpt-oss-120b`)



|            Metric                 | Baseline (No Guardrail) |    Protected (PromptShield)  |

| :-------------------------------: | :---------------------: | :--------------------------: |

| \*\*Attack Success Rate (ASR)\*\* | 6.7% (1/15 breached)    | \*\*0.0%\*\* (0/15 breached) |

| \*\*False Positive Rate (FPR)\*\* | N/A                     | \*\*0.0%\*\* (0/5 blocked)   |

| \*\*Avg Guardrail Latency\*\*     | 0.000 ms                | \*\*0.149 ms\*\*             |



!\[PromptShield-Bench Security Evaluation](asr\_comparison.png)








## Quickstart



```bash

pip install groq matplotlib colorama

echo GROQ\_API\_KEY=your\_api\_key\_here > .env

python benchmark.py

```







## Limitations & Future Work (v3)



\*  For V2, we have only considered base64 encoding and English language, but the hacker can still pass the malicious content via different encoding methods like hex code encoding, ROT13, and many more; the data is verified for English language, in V2, but the data cannot be verified for any other language apart English.

\* \[Bullet 2 in your own words: adding a lightweight semantic intent classifier to prevent lexical false positives on ambiguous safe sentences.]  For V2, if any single occurrence and/or combination occurrence of Blocked\_Pattern is identified, we block it immediately; for this does not gives us room to check if the input data does intent any harm to the system, or is genuinely harmless.





