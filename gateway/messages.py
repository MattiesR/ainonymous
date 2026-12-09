"""
The gateway's fixed replies, in one place.

Its own module rather than a dict inside gw.py, because three different
things need to read it and only one of them can import a browser driver: the
gateway says these, verify_test.py asserts the verifier accepts all of them,
and live_test.py recognises one of them in a reply. Twice in one afternoon a
test matched on wording that had since changed and reported a working control
as broken -- matching on a named message instead of on a sentence is the fix.

No apostrophes anywhere in here: the verifier splits words on `'` because page
text is full of quotes, so "the site's policy" would be two words neither of
which can be reviewed. That cost a round of exactly this bug too.
"""

# Every one of these is egress, and four times now a new one has been written
# with a word nobody added to the verifier's lexicon -- so the boundary
# refused our own refusal and the model was told nothing at all. Naming them
# here lets a test assert that the verifier accepts all of them
# (verify_test.py), which is the mechanism that stops the fifth time.
#
# No apostrophes: the verifier splits words on `'` because page text is full
# of quotes, so "the site's policy" can never be lexicon words. That cost one
# round of this exact bug too.
MSG = {
    "pinned": "refused: navigation is pinned to the configured target origin",
    "unknown": "refused: unknown command",
    "failed": "error: the gateway could not complete that command",
    "robots": ("refused: the site asked automated clients not to fetch that "
               "path"),
    "robots_unknown": ("refused: the site policy for automated clients could "
                       "not be read"),
    "secret_alone": ("refused: a credential is typed on its own, not inside "
                     "other text"),
    "no_download": "refused: no downloadable link at that element",
    "local_only": "refused: that command is local-only",
}
