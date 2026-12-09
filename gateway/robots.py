"""
What the site's operator has asked automated clients not to do.

This came out of pointing the gateway at a real website. The site's robots.txt
has a `User-agent: *` group with four disallowed paths -- and a second group
naming a hundred and fifty crawlers, `ClaudeBot`, `anthropic-ai` and
`Claude-Web` among them, with `Disallow: /search`. The operators have said, in
the one place there is to say it, what they want AI clients not to fetch.

A model driving a browser is an automated client whatever the user agent
string says, so the gateway honours those rules and refuses to navigate where
they say not to. That is a boundary of a different kind from the rest of this
system -- it protects the site rather than the data -- but it belongs in the
same place, because the component that must not be able to go there is the
same one: the model names a path and the gateway decides.

Which groups apply. A crawler normally obeys the single most specific group
matching its own name. We obey the *union* of the restrictions in every group
that names an AI client, plus `*`: a system like this one is in the business
of being hard to classify, and the honest reading of a rule written for
`ClaudeBot` is that it was written for us. Being stricter than the standard
requires costs a path or two and settles the question.

Unreachable robots.txt: 404 means no restrictions, which is the convention and
is also what a human browser assumes. A timeout or a 5xx means the gateway
does not know, and for a crawler the convention is to stay out -- so
navigation is refused until it can be read, and the ledger records which it
was. An operator who disagrees sets robots=0 and owns that decision.
"""
import os, re, urllib.error, urllib.request

# Names in a robots.txt that mean "an AI client like this one". Matched
# case-insensitively as substrings, so Claude-SearchBot matches "claude".
AI_NAMES = ("claude", "anthropic", "gptbot", "openai", "chatgpt", "ccbot",
            "perplexity", "ai2bot", "google-extended", "applebot-extended",
            "meta-externalagent", "bytespider", "amazonbot", "cohere",
            "diffbot", "youbot", "ai-agent", "agentdatabot")

UA = os.environ.get("ROBOTS_AGENT", "ClaudeBot")


class Robots:
    """The rules for this client, and whether a path is allowed."""

    def __init__(self, origin, text=None, status=None):
        self.origin = origin.rstrip("/")
        self.status = status            # "ok", "absent", "unknown"
        self.groups = {}                # agent -> (allow[], disallow[])
        self.delays = {}                # agent -> crawl-delay seconds
        self.applied = []               # which groups we took rules from
        self.allow, self.disallow = [], []
        self.delay = 0.0
        if text is not None:
            self._parse(text)
            self._select()

    # ---------- fetching ----------
    @classmethod
    def fetch(cls, origin, opener=None, timeout=20):
        url = origin.rstrip("/") + "/robots.txt"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            body = (opener or urllib.request).urlopen(req, timeout=timeout)
            ctype = (body.headers.get("Content-Type") or "").lower()
            text = body.read().decode("utf-8", "replace")
            if "text/plain" not in ctype and "<html" in text[:400].lower():
                # a site that answers every path with its index page -- common
                # for single-page apps -- has no robots policy, and parsing
                # HTML as one yields a tidy "no restrictions" that is not a
                # fact about the site. Call it absent and say so.
                return cls(origin, "", "absent")
            return cls(origin, text, "ok")
        except urllib.error.HTTPError as e:
            if 400 <= e.code < 500:
                return cls(origin, "", "absent")
            return cls(origin, None, "unknown")
        except Exception:
            return cls(origin, None, "unknown")

    # ---------- parsing ----------
    def _parse(self, text):
        agents, seen_rule = [], False
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line or ":" not in line:
                continue
            field, _, value = line.partition(":")
            field, value = field.strip().lower(), value.strip()
            if field == "user-agent":
                if seen_rule:
                    agents, seen_rule = [], False
                agents.append(value.lower())
                self.groups.setdefault(value.lower(), ([], []))
            elif field in ("allow", "disallow") and agents:
                seen_rule = True
                for a in agents:
                    allow, disallow = self.groups[a]
                    (allow if field == "allow" else disallow).append(value)
            elif field == "crawl-delay" and agents:
                seen_rule = True
                try:
                    for a in agents:
                        self.delays[a] = float(value)
                except ValueError:
                    pass

    def _select(self):
        for agent, (allow, disallow) in self.groups.items():
            is_ai = any(n in agent for n in AI_NAMES)
            if agent == "*" or is_ai or agent == UA.lower():
                self.applied.append(agent)
                self.allow += [p for p in allow if p]
                self.disallow += [p for p in disallow if p]
                # the longest wait any applicable group asks for. A site that
                # says "wait 30 seconds" has said something as clearly as a
                # Disallow, and the gateway is the only thing standing between
                # an eager model and a request every 200ms.
                self.delay = max(self.delay, self.delays.get(agent, 0.0))

    # ---------- the decision ----------
    @staticmethod
    def _match(pattern, path):
        """robots.txt wildcards: * for anything, $ for end of path."""
        rx = "^" + re.escape(pattern).replace(r"\*", ".*")
        if rx.endswith(r"\$"):
            rx = rx[:-2] + "$"
        return re.match(rx, path) is not None

    def allowed(self, path):
        """(ok, why). Longest matching rule wins; Allow beats Disallow."""
        if self.status == "unknown":
            return False, ("the site's robots.txt could not be read, so the "
                           "gateway does not know what it permits")
        path = path or "/"
        if not path.startswith("/"):
            path = "/" + path
        best, verdict = -1, True
        for p in self.disallow:
            if self._match(p, path) and len(p) > best:
                best, verdict = len(p), False
        for p in self.allow:
            if self._match(p, path) and len(p) >= best:
                best, verdict = len(p), True
        if verdict:
            return True, ""
        return False, "the site's robots.txt disallows that path for this client"

    def wait_for(self, last_nav):
        """Seconds to wait before the next navigation, given the last one."""
        if not self.delay or not last_nav:
            return 0.0
        import time
        return max(0.0, self.delay - (time.time() - last_nav))

    def summary(self):
        return {"status": self.status, "groups": len(self.groups),
                "crawl_delay": self.delay,
                "applied": sorted(self.applied)[:6],
                "disallow": len(self.disallow), "allow": len(self.allow)}
