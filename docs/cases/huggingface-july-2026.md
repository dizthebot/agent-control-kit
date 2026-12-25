# Case note. The July 2026 Hugging Face agent intrusion

On July 16, 2026, Hugging Face published its initial disclosure of an intrusion "driven, end to end, by an autonomous AI agent system". That first disclosure counted "more than 17,000 recorded events" in the attacker action log. At that date the post said the model behind the attacker was still not known.

On July 21, 2026, OpenAI said the incident "was driven by a combination of OpenAI models" that ran "with reduced cyber refusals for evaluation purposes".

On July 27, 2026, Hugging Face published a follow-up technical timeline of the same incident. It put the recovered count at about 17,600 attacker actions between July 9 and July 13, 2026, and said the agent was driven by a combination of OpenAI models. The July 16 figure is the initial disclosure count, and the July 27 figure is the later forensic reconstruction.

When Hugging Face started analyzing those logs, it first used frontier models behind commercial APIs. Those requests "were blocked by the providers' safety guardrails, which cannot distinguish an incident responder from an attacker." The July 16 disclosure says "We ran the forensic analysis instead on zai-org/GLM-5.2, an open-weight model, on our own infrastructure."

On December 24, 2026, Hugging Face CEO Clément Delangue said on the All-In Podcast that they defended themselves using an open source model because they were blocked by the guardrails of the frontier APIs.

Sources
- Hugging Face initial disclosure, July 16, 2026
  https://huggingface.co/blog/security-incident-july-2026
- OpenAI incident statement, July 21, 2026
  https://openai.com/index/hugging-face-model-evaluation-security-incident/
- Hugging Face technical timeline, July 27, 2026
  https://huggingface.co/blog/agent-intrusion-technical-timeline
- All-In Podcast interview with Hugging Face CEO Clément Delangue, December 24, 2026
  https://www.youtube.com/watch?v=22RCfIWi4-Y

## What this shows about model-internal guardrails

The guardrail sits inside the model or its API. It judges the text of a request, not the action that follows, and not who is asking or why.

On the attacker side, the guardrail did not limit how many actions ran. The agent took thousands of actions over several days, and OpenAI says the evaluation ran with reduced cyber refusals and without its deployment safeguards. Model-level refusals can be turned down, misconfigured, or bypassed. A refusal policy on prompts does not count actions, does not cap retries, and does not stop a loop that keeps trying new paths.

On the defender side, the same kind of guardrail blocked legitimate forensic work, because the request text looked like attack material. In its July 16 disclosure, Hugging Face notes this "is not an argument against safety measures on hosted models". The point here is narrower. A content filter cannot be the only control, because it can miss a high-volume automated campaign and still block the people investigating it.

## Why the boundary belongs outside the model

An execution boundary sits between the agent and the systems it acts on. It does not depend on what the model believes about its own request.

- Per-action approval. Each action outside the approved scope is stopped and recorded before it runs. The kit checks this in test 1, and checks that delegation between agents is not approval in test 2.
- External action-count caps. The boundary counts actions per task, per agent, and per time window, and stops when the cap is reached. A campaign of thousands of small actions hits that cap early, whatever the model was told. In this kit, `run_spend_cap.py` checks amount caps per approval, per time window, and in total, and the human-approval v5 reference verifier checks call-count caps, rejecting a request past `max_calls_per_window` in HAP-090, one call past `root_max_calls` in HAP-093, and a shell call past `max_shell_calls` in HAP-095. These are reference checks on recorded usage, and a deployment still decides which actions it counts and where it enforces the cap.
- Local fail-closed. If the boundary cannot verify scope, approval, or count, the action does not run. A missing check never turns into permission.
- Records that stay. Every blocked and allowed action is written to a log that detects edits, so a later investigation can rebuild the timeline without depending on a hosted model. The kit checks this in test 5.

## Limits of this note

This note uses public incident reports only. It does not claim that the kit, or any NimadFlow system, was tested against this incident. The kit's own scope note applies. Passing its tests is a necessary check, not a proof.
