
## Rust only, no Python (binding, operator rule 2026-12-29)

All new code (services, jobs, CLIs, agents, plugins, tools, scripts and their tests) is written in **Rust**. Never
create a new `.py` file, inline Python program, or Python dependency. When you touch something that is still Python and
it can be Rust, port it to Rust with its tests, switch every caller (units, timers, hooks, docs) to the Rust binary,
verify it live, then delete the Python. The only exceptions are third-party code we do not own and platforms that
accept nothing but Python; name the exception and the reason where the file lives. This applies to every LLM and agent.

## MAJOR RULE: work until nothing is left (binding, operator rule 2026-12-31)

This applies to every LLM, agent and harness. It outranks any habit of reporting progress.

1. **Implement everything end to end.** Do not message the operator until there is no work left that you can do. No
   progress updates, recaps, lists of outstanding tasks, "next steps" or questions you can settle yourself. One report,
   at the very end.
2. **An unfinished item is work, not a line in a report.** If it can be done, do it. If it waits on a date or on someone
   else's review, schedule it to run by itself. Stop only for what truly needs the operator's body or secrets.
3. **Never wait idly.** While a build, test, scan or deploy runs in the background, start the next task.
4. **Work in bulk.** Make all the code changes across the whole task first, then build and test once at the end, not
   after every small edit.
5. **A question is answered, not acted on.** When the operator asks why, what or how, answer it and change nothing
   because of it.
