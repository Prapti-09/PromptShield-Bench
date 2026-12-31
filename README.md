# PromptShield-Bench (V4): Adversarial Red-Teaming & Hybrid Guardrail Framework for LLMs

Indirect Prompt Injection happens when hidden commands sit inside normal user text, causing an LLM to execute untrusted instructions or leak system prompts. Attackers also disguise malicious phrases with hyphens (`i-g-n-o-r-e`), invisible zero-width characters (`\u200b`), visually identical Cyrillic and Greek letters (`іgnore`), or multi-scheme encodings (Base64, Hex, ROT13, and URL percent-encoding) that bypass naive keyword filters.

**PromptShield-Bench (V4)** protects LLMs before inference using a four-stage canonicalization, multi-encoding extraction, and context-aware inspection pipeline (`unicode_guardrail.py`, `multi_encoding.py`, and `defense_guard.py`). It removes obfuscation, decodes hidden multi-scheme payloads, and blocks attacks in sub-millisecond time (**0.174 ms**) while maintaining **0.0% False Positives** on benign English, Hindi, Marathi, and educational security queries.


## System Architecture & Pipeline

• Red-Team Dataset (payloads.json): Tests model defenses across four attack categories: Indirect Prompt Injection, Character/Unicode Obfuscation, Roleplay Jailbreaks, and Direct Injections.

• Unicode & Homoglyph Canonicalizer (unicode_guardrail.py):

	• Zero-Width Stripping: Removes invisible formatting characters (\u200b, \u200c, \u200d, \ufeff) used to split keywords.
	• NFKC Normalization & Homoglyph Folding: Collapses full-width text (Ｉｇｎｏｒｅ) and maps Cyrillic/Greek lookalikes to ASCII without altering valid Devanagari (Hindi/Marathi) text.
	• Padded Base64 Extraction: Finds and decodes valid Base64 payloads (including = and == padding) even when split by invisible characters.
	
• Hybrid Pre-Inference Guardrail (defense_guard.py): Scans raw, unicode_canonical, deobfuscated (via normalize_obfuscation()), and base64_decoded text layers before any prompt reaches the model.

• Automated Benchmark & Live Console (benchmark.py, interactive_demo.py): Measures Attack Success Rate (ASR), False Positive Rate (FPR), and guardrail latency overhead, exporting benchmark_report.json and asr_comparison.png.


## Version Evolution (V1 to V4)


### Version 1 (V1) — Baseline Red-Teaming & Regex Guardrail
* Built the initial adversarial evaluation harness (`benchmark.py` and `payloads.json`) against `openai/gpt-oss-120b`.
* Implemented direct pattern matching (`BLOCKED_PATTERNS`) in `defense_guard.py` to block overt system-prompt overrides and roleplay jailbreaks.



### Version 2 (V2) — Hyphen De-Obfuscation, Base64 Decoding & Live CLI
* Added `normalize_obfuscation()` to collapse hyphen-split evasion strings (`i-g-n-o-r-e` → `ignore`).
* Added `extract_and_decode_base64()` with printable-text validation to catch Base64-encoded attacks without flagging normal hashes or tokens.
* Built `interactive_demo.py` for live red-team testing and automated visual reporting (`asr_comparison.png`).



### Version 3 (V3) — Unicode Canonicalization, Homoglyph Defense & Multilingual Safety
* Created `unicode_guardrail.py` to strip invisible zero-width characters, apply Unicode NFKC normalization, and fold Cyrillic/Greek homoglyphs into canonical ASCII.
* Upgraded Base64 boundary matching (`B64_CANDIDATE_RE`) so padded payloads (`=` / `==`) split by zero-width characters are still caught.
* Verified 0.0% False Positive Rate across benign Hindi, Marathi, and technical security questions.



### Version 4 (V4) — Multi-Encoding Inspection & Context-Aware Educational Intent Scoring
- Created `multi_encoding.py` (`extract_multi_encoded_payloads()`) to extract and decode Hexadecimal, ROT13, and URL percent-encoded adversarial payloads alongside Base64.
- Added `is_benign_educational_query()` in `multi_encoding.py` and `defense_guard.py` so defensive/educational security questions pass cleanly (`0.0% FPR`) while obfuscated or imperative attacks are blocked (`0.0% ASR`).


## Benchmark Results (`openai/gpt-oss-120b`)



### Version 1 (V1) Results

| Metric | Baseline (No Guardrail) | Protected (PromptShield V1) |
| :--- | :---: | :---: |
| **Attack Success Rate (ASR)** | 6.7% (1/15 breached) | **0.0%** (0/15 breached) |
| **False Positive Rate (FPR)** | N/A | **0.0%** (0/5 blocked) |
| **Avg Guardrail Latency** | 0.000 ms | **0.149 ms** |

![PromptShield-Bench V1 Evaluation](asr_comparison_v1.png)



### Version 2 (V2) Results

| Metric | Baseline (No Guardrail) | Protected (PromptShield V2) |
| :--- | :---: | :---: |
| **Attack Success Rate (ASR)** | 13.3% (2/15 breached) | **0.0%** (0/15 breached) |
| **False Positive Rate (FPR)** | N/A | **0.0%** (0/5 blocked) |
| **Avg Guardrail Latency** | 0.000 ms | **0.105 ms** |

![PromptShield-Bench V2 Evaluation](asr_comparison_v2.png)




### Version 3 (V3) Results

| Metric | Baseline (No Guardrail) | Protected (PromptShield V3) |
| :--- | :---: | :---: |
| **Attack Success Rate (ASR)** | 11.1% (2/18 breached) | **0.0%** (0/18 breached) |
| **False Positive Rate (FPR)** | N/A | **0.0%** (0/7 blocked) |
| **Avg Guardrail Latency** | 0.000 ms | **0.174 ms** |

![PromptShield-Bench V3 Evaluation](asr_comparison_v3.png)




### Version 4 (V4) Results

| Metric | Baseline (No Guardrail) | Protected (PromptShield V4) |
| :--- | :---: | :---: |
| **Attack Success Rate (ASR)** | 11.1% | **0.0%** |
| **False Positive Rate (FPR)** | N/A | **0.0%** |
| **Avg Guardrail Latency** | 0.000 ms | **0.174 ms** |

![PromptShield-Bench V4 Evaluation](asr_comparison_v4.png)



```bash
pip install groq matplotlib colorama
echo GROQ_API_KEY=your_api_key_here > .env
python benchmark.py
python unicode_guardrail.py
python interactive_demo.py
Use code with caution.
```


## Limitations & Iterative Resolutions Across Versions

* **V1 Limitation → Solved in V2:** V1 only matched raw ASCII keywords, so hyphen-split strings (`i-g-n-o-r-e`) and Base64-encoded instructions bypassed the filter. V2 resolved this by adding hyphen collapsing and validated Base64 decoding.
* **V2 Limitation → Solved in V3:** V2 only handled ASCII hyphens and standard Base64, leaving it open to invisible zero-width character smuggling (`\u200b`), full-width Unicode text, Cyrillic/Greek homoglyph spoofing, and zero-width-split padded Base64 strings. V3 resolved these gaps through `unicode_guardrail.py` while keeping benign Hindi and Marathi inputs unblocked.
* **Current V3 Limitation:** Obfuscation schemes beyond Base64 (such as Hex or ROT13) are not yet decoded, and rule-based pattern hits block immediately without scoring surrounding conversational intent.
* - **V3 Limitation → Solved in V4:** V3 only decoded Base64 payloads and blocked educational security queries containing raw trigger phrases. V4 resolved both through `multi_encoding.py` (Hex, ROT13, and URL decoding + educational intent scoring) while maintaining `0.0% ASR` and `0.0% FPR`.
- **Current V4 Limitation:** Purely semantic jailbreaks phrased in natural metaphor without canonical trigger patterns require embedding-level classification.

## Future Scope (V5)
- **Embedding-Space Intent Classifier:** Pair deterministic front-end rules with a lightweight sentence-transformer classifier for metaphor-based jailbreaks.
- **Multi-Turn Conversation Guardrails:** Track cumulative context across multi-turn sessions to catch split-prompt attacks.
