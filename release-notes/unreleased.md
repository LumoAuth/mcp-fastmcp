# LumoAuth for FastMCP: unreleased

**Release Date:** to be set at release  
**Tag:** to be set at release

The sections below describe changes that are in the source and in no published version. At release, this file gets the name of the version.

---

## Highlights

### Who approves a call of a tool that asks a person (README)

The README now says who approves the call of a tool with the effect `ask`. The effect works on every plan. On the Business plan, which includes separation of duties for agent approvals, a person other than the agent's owner approves each call. On the Developer and Pro plans the owner of the agent may also decide a call, with the permission `jit.approve`. A call that waits for a person counts as one of the requests that the plan includes each month. No code changed for this.

### A `LICENSE` file

The repository and the source distribution now hold the text of the Apache License 2.0, the license that `pyproject.toml` and the README name. The license did not change.

## Upgrade Notes

These two changes need no step from you.
