---
name: Feature or policy request
about: Suggest a change, a new preset, or a rule moat should (not) enforce
labels: enhancement
---

**What do you want to do?**
<!-- The task, not the solution. Example: "let the git server diff two revisions without a prompt". -->

**Feature or policy?**
- [ ] New or changed feature
- [ ] Policy: a call moat blocks but should allow, or allows but should block
- [ ] New or changed preset

**For policy requests: the call**
<!-- Tool name and arguments, and what `moat explain` prints for it (remove secrets and private paths). -->

```text
moat explain --preset <preset> --tool <tool> --args '<json>'
```

**Wrapped MCP server and version:**

moat is a policy proxy, not a sandbox. Requests to isolate the server process are out of scope.
A call that gets through although it should be blocked is a security issue: report it privately (see SECURITY.md).
