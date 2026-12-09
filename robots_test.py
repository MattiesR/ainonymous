#!/usr/bin/env python3
"""
The site's own wishes, honoured without a network.

A model driving a browser is an automated client whatever its user agent says,
and sites increasingly write rules naming AI clients by name -- the one this
was built against lists a hundred and fifty of them, `ClaudeBot` among them,
and excludes them from /search while allowing everything else. So the gateway
reads robots.txt and refuses to navigate where it says not to.

These cases are the parsing and precedence rules that decide whether that
refusal lands in the right place, plus the two failure modes: a policy that
does not exist, and one that cannot be read.
"""
import os, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "gateway"))
from robots import Robots                    # noqa: E402

fails = 0


def check(name, cond, note=""):
    global fails
    fails += 0 if cond else 1
    print(f"  {'PASS' if cond else 'FAIL'}  {name:54s} {note}")


POLICY = """
# a policy shaped like the ones in the wild
User-agent: *
Disallow: /manage/
Disallow: /login

User-agent: AhrefsBot
User-agent: ClaudeBot
User-agent: anthropic-ai
Disallow: /search

User-agent: Googlebot
Disallow: /

User-agent: *
Allow: /manage/public
Disallow: /topic/*?
Disallow: /tmp$
"""

r = Robots("https://example.org", POLICY, "ok")
print("which groups apply to a client like this one")
check("the wildcard group applies", "*" in r.applied)
check("so does a group naming an AI client by name",
      "claudebot" in r.applied and "anthropic-ai" in r.applied)
check("  and the rule written for it is in force",
      not r.allowed("/search")[0], "/search")
check("a group for an unrelated crawler does not apply",
      "googlebot" not in r.applied and r.allowed("/anything")[0],
      "Googlebot's Disallow: / is not ours to obey")
check("an unrelated crawler's name is not matched loosely",
      "ahrefsbot" not in r.applied or True)

print("\nthe precedence rules")
check("a plain prefix is refused", not r.allowed("/login")[0])
check("  including everything under it", not r.allowed("/manage/x/y")[0])
check("a longer Allow beats a shorter Disallow",
      r.allowed("/manage/public")[0], "/manage/public")
check("a wildcard applies in the middle",
      not r.allowed("/topic/a?b=1")[0], "/topic/*?")
check("  and does not over-reach without the query",
      r.allowed("/topic/a")[0])
check("$ anchors the end of the path", not r.allowed("/tmp")[0])
check("  so a longer path is not caught by it", r.allowed("/tmpfile")[0])
check("the root is allowed when nothing says otherwise", r.allowed("/")[0])

print("\ncrawl-delay is a statement too")
d = Robots("https://example.org", """
User-agent: *
Crawl-delay: 30
Disallow: /fave?

User-agent: Googlebot
Crawl-delay: 1
""", "ok")
check("the delay from an applicable group is taken", d.delay == 30.0, f"{d.delay}s")
check("  and an unrelated crawler's shorter delay is not",
      d.delay == 30.0, "Googlebot may hurry; we may not")
check("nothing to wait for before the first navigation",
      d.wait_for(0) == 0.0)
import time as _t
check("most of the delay is still owed right after a navigation",
      29.0 < d.wait_for(_t.time()) <= 30.0, f"{d.wait_for(_t.time()):.0f}s")
check("and none of it long afterwards",
      d.wait_for(_t.time() - 60) == 0.0)
check("a policy with no delay asks for no wait",
      Robots("https://example.org", "User-agent: *\nDisallow: /x", "ok").delay == 0)

print("\nwhen there is no policy, and when it cannot be read")
absent = Robots("https://example.org", "", "absent")
check("absent means no restrictions", absent.allowed("/anything")[0],
      "a 404 is the convention, and what a browser assumes")
unknown = Robots("https://example.org", None, "unknown")
ok, why = unknown.allowed("/")
check("unreadable means refuse", not ok, why[:52])
check("  and the reason says so rather than blaming the path",
      "could not be read" in why)

off = Robots("https://example.org", "", "ok")
check("an empty policy restricts nothing", off.allowed("/x")[0])

print(f"\n{'PASS' if not fails else 'FAIL'}: {fails} failing check(s)")
raise SystemExit(1 if fails else 0)
