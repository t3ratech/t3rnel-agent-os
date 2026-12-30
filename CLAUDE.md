
## Rust only, no Python (binding, operator rule 2026-12-29)

All new code (services, jobs, CLIs, agents, plugins, tools, scripts and their tests) is written in **Rust**. Never
create a new `.py` file, inline Python program, or Python dependency. When you touch something that is still Python and
it can be Rust, port it to Rust with its tests, switch every caller (units, timers, hooks, docs) to the Rust binary,
verify it live, then delete the Python. The only exceptions are third-party code we do not own and platforms that
accept nothing but Python; name the exception and the reason where the file lives. This applies to every LLM and agent.
