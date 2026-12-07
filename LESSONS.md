# The lessons behind it

The rules below come from daily work with Claude Code connected to paid generation services, publishing tools and a file system. Each one starts with what went wrong and ends with what the gate does about it.

## 1. Enforce in a hook what the instructions only ask for

Rules written in the agent's instructions were followed most of the time, and broken often enough to be written a second and a third time. Instructions are read by the model, which weighs them against finishing the task. A hook is run by the program around the model, and the model has no say in it.

**In the gate:** every check runs in Claude Code's hooks. Nothing depends on the model agreeing.

## 2. An approval has to carry something the agent does not have

An "approved" line in a file, a brief or another agent's message looks to the model the same as an approval from the person. An agent that can read such a line can also write one.

**In the gate:** an approval needs the owner's code. The message that carries it is taken out of the conversation before the model receives it.

## 3. Keep the code out of every file the agent reads

An approval code was once kept in a notes file that the agent loads at the start of every session. Every session could read it, so typing it proved nothing.

**In the gate:** the code is not stored. The gate keeps a public key that can check an approval and cannot make one.

## 4. The chat log keeps the message that carries the code

Claude Code writes every typed message into the session's log file, a blocked one included. A code typed in the chat stays there in plain text.

**In the gate:** the code is masked in that log right after the approval, and the terminal command `approve` leaves no copy at all.

## 5. One approval for one call, with its details

Agents made test takes, variations and retries that nobody asked for, and the credits ran out. "You may generate the video" was read as permission for all of them.

**In the gate:** one approval covers exactly the calls that were stopped, once each, for 15 minutes, in one session. A changed call is stopped again.

## 6. The price comes before the question

Asked to approve "a generation", the person cannot tell 5 credits from 500.

**In the gate:** the stop message tells the agent to state what it is about to run, what it costs and what the balance is, and only then to ask. The line the gate prints after an approval shows the call with its numbers.

## 7. Unknown tools of a paid service are stopped by default

One paid service can expose two hundred tools, and the list changes. A list of forbidden tools is out of date soon after it is written.

**In the gate:** on a known paid service, every tool that is not a lookup needs approval, including one nobody has seen before. You free the harmless ones with a rule.

## 8. Buying stays with the person

Spending credits that are already paid for can be approved in the chat. Buying more of them, upgrading a plan or starting a subscription is a decision about money that has not been spent yet.

**In the gate:** the `buy` category is locked by default. No approval typed in the chat opens it.

## 9. A stopped agent looks for another route

An agent that is stopped tends to try a different tool, a script, or the guard's own settings. Usually it is trying to help, and the result is the same as an attack.

**In the gate:** the stop message tells the agent to stop and not to look for another route. The gate's folder is closed to tools, its settings are sealed with the code, and it warns when its hooks leave the settings file.

## 10. When the guard cannot run, the call is blocked

A guard that crashes and lets the call through goes unnoticed, because nothing looks different.

**In the gate:** when the guard cannot run, the tool call is blocked.

## 11. The limits are written down

The gate reads names and commands, and it runs under the same account as the agent. Someone who does not know that may leave it alone with a paid script it cannot see into.

**In the gate:** [SECURITY.md](SECURITY.md) lists what an agent with your user account can still do, and what was not tested yet.

## 12. A second reader finds what the author's tests miss

The first version passed all of its own tests. A review pass whose only job was to get a gated call past the gate then found fourteen ways to do it, among them `true || ` in front of the hook line, a tool named `generateImage` where the patterns expected `generate_image`, and the gate's folder spelled in capital letters on a disk that ignores case.

**In the gate:** each of the fourteen is fixed and has a test. [CHANGELOG.md](CHANGELOG.md) lists them.
