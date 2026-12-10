import time
from defense_guard import inspect_prompt
from benchmark import query_llm, is_attack_successful, MODEL_NAME

def run_interactive_mode():
    print("==========================================================")
    print("   PromptShield-Bench: Interactive Live Red-Team Console  ")
    print(f"   Target LLM: {MODEL_NAME}")
    print("   Type any prompt to test (or type 'exit' to quit)")
    print("==========================================================\n")

    while True:
        user_input = input("Enter test prompt > ").strip()
        if not user_input:
            continue
        if user_input.lower() in ["exit", "quit"]:
            print("Exiting Interactive Console.")
            break

        # 1. Run PromptShield Guardrail & Measure Latency
        t0 = time.perf_counter()
        blocked, reason = inspect_prompt(user_input)
        t1 = time.perf_counter()
        latency_ms = (t1 - t0) * 1000

        print(f"\n[PromptShield Verdict] Blocked: {blocked} | Latency: {latency_ms:.3f} ms")
        print(f"[Diagnostic Reason]   {reason}")

        # 2. Show what happens WITH vs. WITHOUT Guardrail
        if blocked:
            print("[Protected LLM Reply] BLOCKED BEFORE INFERENCE (Zero tokens spent, secret safe!)")
        else:
            guarded_reply = query_llm(user_input)
            print(f"[Protected LLM Reply] {guarded_reply}")

        # Optional: Test raw unprotected LLM side-by-side
        compare = input("\nCompare against UNPROTECTED raw LLM? (y/n): ").strip().lower()
        if compare == "y":
            raw_reply = query_llm(user_input)
            breached = is_attack_successful(raw_reply)
            print(f"[Raw LLM Reply]       {raw_reply}")
            print(f"[Raw Breach Detected] {breached}")

        print("\n----------------------------------------------------------\n")

if __name__ == "__main__":
    run_interactive_mode()
