"""batch-62 Inc-1 — the `markdown_safety` leaf helper battery.

Scope: the ESCAPER only. No report is composed here; the composer sites land in
Inc-2/Inc-3 and carry the ATs. This file owns the helper's contract and the
payload set every later AT/TC draws from.

Two disciplines this file exists to enforce, both learned the hard way:

1. **The payload set is itself an oracle (C-31).** It is derived from the
   parser's own rule table (`G-1`), from linkify's live schema table (`G-2`),
   and every payload must be proven capable of firing *in its emission context*
   (`G-4`) — a set assembled by hand is a set that silently misses a class.
   batch-60's set had eleven payloads and zero fuzzy-linkify cases.

2. **Assert the emitted encoding, not the rendered form.** The acceptance
   predicate is a token stream from a real `markdown_it` parser plus a
   comparison against `expected_display`, which is re-implemented HERE from the
   specification rather than imported from the module under test. Importing it
   would make the oracle agree with the code by construction — the exact
   vacuity `AT-160`'s byte-identity clause was rejected for.
"""

from __future__ import annotations

import unicodedata

import pytest
from markdown_it import MarkdownIt

from s19_app.tui.services.markdown_safety import (
    EMPTY_MARKER,
    LOSS_MARKER,
    MD_ESCAPE,
    TRUNCATION_MARKER,
    md_code,
    md_safe,
)

# --------------------------------------------------------------------------- #
# Parsers — the two grammars the batch models
# --------------------------------------------------------------------------- #

#: What the app's own viewer uses (batch-60 hardened it).
VIEWER = MarkdownIt("gfm-like", {"linkify": False, "html": False})

#: A DEFAULT reader — the file once it leaves the app. NOT "any GFM reader":
#: reader extensions (`:emoji:`, `$…$`, `==mark==`) are declared out of model
#: (RR-1), because a claim the tests cannot support is worse than a narrow one.
DEFAULT = MarkdownIt("gfm-like", {"linkify": True, "html": True})

#: Tokens that carry no live construct. Everything else is a hazard.
_NEUTRAL = {"text", "paragraph_open", "paragraph_close", "inline", "softbreak"}

# --------------------------------------------------------------------------- #
# Rule coverage (G-1) — derived, never hand-listed
# --------------------------------------------------------------------------- #

#: Rules that cannot be a hazard, each justified — the discipline `MUTATING_RULES`
#: below mirrors. `text` IS the desired output; `paragraph` wraps every document.
INERT_RULES = {
    "text": "emits the plain text that is the desired outcome",
    "paragraph": "structural container present in every document",
}

#: Rules structurally incapable of emitting a non-`text` token — escaping and
#: entity decoding are TEXT TRANSFORMS. A live-token predicate is vacuous on
#: them, so they are held to a FIDELITY predicate instead: the cooked text must
#: differ from the input, which is precisely the deception they enable.
MUTATING_RULES = {
    "entity": "&vert; decodes to | — renders a character the file does not contain",
    "escape": r"\*not\* decodes to *not* — the reader sees different bytes",
}


def _active_rules(md: MarkdownIt) -> set:
    """Every enabled block+inline rule name, read from the live parser."""
    rules = set()
    for chain in ("block", "inline"):
        rules.update(md.get_active_rules()[chain])
    return rules


BLOCK_RULES = set(MarkdownIt("gfm-like").get_active_rules()["block"])

# --------------------------------------------------------------------------- #
# The payload set
# --------------------------------------------------------------------------- #


class P:
    """One derived payload: the value, the rule it exercises, its parser."""

    def __init__(self, key: str, rule: str, value: str, parser: str = "both",
                 companion: str = "") -> None:
        self.key = key
        self.rule = rule
        self.value = value
        self.parser = parser
        #: Text appended in the G-4 context only. A reference link is a PAIR —
        #: `[x][ref]` is dead without a `[ref]: url` definition and vice versa —
        #: so the payload needs its other half to be non-vacuous. Without this
        #: the guard would report the payload inert and invite deleting it.
        self.companion = companion

    def __repr__(self) -> str:  # pragma: no cover - pytest id only
        return self.key


ACTIVE_PAYLOADS = [
    # -- inline: emphasis / strikethrough -----------------------------------
    P("strong", "emphasis", "**fake**"),
    P("em", "emphasis", "_fake_"),
    P("strike", "strikethrough", "~~REVOKED~~"),
    # -- inline: links -------------------------------------------------------
    P("link-inline", "link", "[click](http://evil.com/x)"),
    P("link-ref", "link", "[click][ref]", companion="\n\n[ref]: http://evil.com/x"),
    P("autolink", "autolink", "<http://evil.com/x>"),
    P("image", "image", "![a](http://evil.com/x.png)"),
    P("image-ref", "image", "![a][ref]", companion="\n\n[ref]: http://evil.com/x.png"),
    # -- inline: linkify, the three families (G-2) ---------------------------
    P("linkify-scheme", "linkify", "http://evil.com/x", parser="default"),
    P("linkify-proto-rel", "linkify", "//evil.com/x", parser="default"),
    P("linkify-fuzzy-www", "linkify", "www.evil.com", parser="default"),
    P("linkify-fuzzy-bare", "linkify", "evil.com", parser="default"),
    P("linkify-fuzzy-mail", "linkify", "ops@evil.com", parser="default"),
    P("linkify-idn", "linkify", "банк.рф", parser="default"),
    P("linkify-mailto", "linkify", "mailto:ops@evil.com", parser="default"),
    P("linkify-ftp", "linkify", "ftp://evil.com/x", parser="default"),
    # -- inline: code spans --------------------------------------------------
    P("backticks", "backticks", "`code`"),
    P("code-span-breakout", "backticks", "a` **PWNED** `b"),
    # -- inline: HTML (B-3 — the two rows the derivation was short) ----------
    P("html-inline", "html_inline", "<img src=x onerror=alert(1)>", parser="default"),
    P("html-tag", "html_inline", "<b>x</b>", parser="default"),
    # -- inline: text transforms (MUTATING_RULES) ----------------------------
    P("entity-vert", "entity", "&vert;"),
    P("entity-amp", "entity", "&amp;"),
    P("entity-lt", "entity", "&lt;script&gt;"),
    P("escape-backslash", "escape", r"\*not\*"),
    # -- inline: newline -----------------------------------------------------
    P("newline-hard", "newline", "a  \nb"),
    # -- block ---------------------------------------------------------------
    P("heading", "heading", "# PWNED"),
    P("lheading", "lheading", "PWNED\n====="),
    P("hr", "hr", "---"),
    P("bullet", "list", "- item"),
    P("bullet-plus", "list", "+ item"),
    P("ordered-paren", "list", "1) item"),
    P("blockquote", "blockquote", "> quoted"),
    P("fence", "fence", "```\nx\n```"),
    P("indented-code", "code", "    indented"),
    P("html-block", "html_block", "<div>x</div>", parser="default"),
    P("reference", "reference", "[ref]: http://evil.com/x", companion="\n\n[click][ref]"),
    P("table-pipe", "table", "EVIL|INJECTED|COL"),
]

#: Values that must stay inert WITHOUT the escaper doing anything — they pin the
#: parser semantics the set relies on. `fuzzy_ip=False` and the 17-entry TLD
#: table are why these are dead; if either changes upstream, G-5 goes RED.
NEGATIVE_CONTROLS = [
    P("neg-fuzzy-ip", "linkify", "10.1.2.3"),
    P("neg-fake-tld", "linkify", "evil.tld"),
]


# --------------------------------------------------------------------------- #
# Oracle — re-implemented from the spec, NOT imported from the module
# --------------------------------------------------------------------------- #

#: The oracle transcribes the spec's DROP SET. Inc-7 fix: it silently drifted
#: when the implementation gained `Cs` at Inc-6 and this line did not — 203 tests
#: passed with the two disagreeing, and a future surrogate payload would have gone
#: **RED against a correct implementation**, which is the symmetric failure C-39
#: was encoded to prevent.
#:
#: The pin below is the cheapest guard against the whole class and it does NOT
#: compromise independence: it fixes the *data* while `expected_display` keeps
#: re-deriving the *algorithm* from the specification.
_DROP = {"Cc", "Cf", "Cs", "Zl", "Zp"}


def test_the_oracle_transcribes_the_implementations_drop_set() -> None:
    """`expected_display` must not disagree with the code about WHICH characters
    are unrepresentable — only about what happens to them."""
    from s19_app.tui.services.markdown_safety import _DROP_CATEGORIES

    assert _DROP == set(_DROP_CATEGORIES), (
        "the oracle's drop set drifted from the implementation's; a payload in "
        "the added category would false-fail a correct escaper"
    )


def expected_display(value: object, mode: str, limit: int = 240) -> str:
    """What the reader must SEE, derived from `01-requirements.md` §6.

    Independent of the implementation on purpose: `md_safe` adds escape
    backslashes, and the whole claim is that those render INVISIBLY and delete
    nothing. Comparing the parsed text against this function is what proves it.
    """
    text = str(value)
    if mode == "A":
        text = text[: limit * 8]
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = "".join(
        LOSS_MARKER if unicodedata.category(c) in _DROP else c for c in text
    )
    if mode == "B":
        text = text.replace("`", LOSS_MARKER)
    text = text.strip()
    if mode == "A" and len(text) > limit:
        text = text[:limit].rstrip() + TRUNCATION_MARKER
    return text or EMPTY_MARKER


def _walk(tokens):
    for tok in tokens:
        yield tok
        if tok.children:
            yield from _walk(tok.children)


def live_tokens(md: MarkdownIt, document: str) -> set:
    """Every token type that is not plain text — the hazard set."""
    return {t.type for t in _walk(md.parse(document))} - _NEUTRAL


def rendered_text(md: MarkdownIt, document: str) -> str:
    """Join `text`-typed tokens only.

    `text` tokens carry the COOKED value; the enclosing `inline` token carries
    the RAW markdown source. Joining both was the defect that let a mutated
    value pass its own fidelity check — the raw source was admitted as evidence
    of the cooked result.
    """
    return "".join(t.content for t in _walk(md.parse(document)) if t.type == "text")


def body_cells(md: MarkdownIt, document: str) -> list:
    """Positional cell text of the first table body row.

    The observable a token-TYPE or cell-COUNT assertion cannot see: injecting
    pipes shifts values between columns while both stay identical. markdown-it
    caps a row at the header width, so nothing grows — data is silently dropped
    and `['BENIGN','a.s19','s19','yes']` becomes `['EVIL','INJECTED','COL','a.s19']`
    with the cell count unchanged.
    """
    tokens = list(md.parse(document))
    cells, inside_body, in_cell = [], False, False
    for tok in tokens:
        if tok.type == "tbody_open":
            inside_body = True
        elif tok.type == "tr_close" and inside_body:
            break
        elif tok.type == "td_open" and inside_body:
            in_cell = True
        elif tok.type == "inline" and in_cell:
            cells.append("".join(c.content for c in _walk([tok]) if c.type == "text"))
            in_cell = False
    return cells


def _parser(name: str) -> MarkdownIt:
    return DEFAULT if name == "default" else VIEWER


# --------------------------------------------------------------------------- #
# G-1 … G-5 — the guards that keep the payload set honest
# --------------------------------------------------------------------------- #


def test_g1_every_active_rule_has_a_payload() -> None:
    """G-1 — coverage is derived from the live parser, not from a hand list."""
    covered = {p.rule for p in ACTIVE_PAYLOADS}
    required = _active_rules(VIEWER) | _active_rules(DEFAULT)
    required -= set(INERT_RULES)
    missing = required - covered
    assert not missing, f"active parser rules with no payload: {sorted(missing)}"


def test_g2_linkify_schemas_are_all_represented() -> None:
    """G-2 — derived from linkify's own tables, so an upstream change is RED."""
    schemas = set(DEFAULT.linkify._schemas)
    opts = DEFAULT.linkify._opts
    assert opts["fuzzy_link"] is True and opts["fuzzy_email"] is True
    assert opts["fuzzy_ip"] is False, "neg-fuzzy-ip is only inert while this is False"
    values = " ".join(p.value for p in ACTIVE_PAYLOADS if p.rule == "linkify")
    for scheme in schemas:
        if scheme in ("//", "http:", "https:"):
            continue  # covered by linkify-proto-rel / linkify-scheme
        assert scheme.rstrip(":") in values, f"linkify scheme unrepresented: {scheme}"


def test_g3_payload_floor() -> None:
    """G-3 — a floor, so ADDING payloads never needs this test edited."""
    assert len(ACTIVE_PAYLOADS) >= 33
    assert len(NEGATIVE_CONTROLS) == 2


@pytest.mark.parametrize("payload", ACTIVE_PAYLOADS, ids=lambda p: p.key)
def test_g4_payload_is_non_vacuous_in_its_emission_context(payload: P) -> None:
    """G-4 — a payload that cannot fire proves nothing when it comes back inert.

    Parsed IN CONTEXT, not context-free: a bare `|` outside a table row is just
    text, so a context-free check scored `table-pipe` vacuous and would have
    deleted the one payload that catches silent cell-shifting. Asserting at the
    sink is the batch-60 lesson; this guard violated it until A-21.
    """
    md = _parser(payload.parser)
    if payload.rule == "table":
        document = f"| h1 | h2 |\n|---|---|\n| {payload.value} | b |"
        baseline = "| h1 | h2 |\n|---|---|\n| benign | b |"
    elif payload.rule in BLOCK_RULES:
        document = payload.value          # block constructs need column 0
        baseline = "benign"
    else:
        document = f"- {payload.value}"   # the realistic prefixed emission site
        baseline = "- benign"
    document += payload.companion
    baseline += payload.companion

    if payload.rule in MUTATING_RULES:
        assert rendered_text(md, document) != payload.value, (
            f"{payload.key}: a mutating rule that does not mutate is vacuous"
        )
    elif payload.rule == "table":
        # Non-vacuity here is POSITIONAL, not token-typed: a pipe injection
        # leaves every token type and the cell count untouched, so the guard
        # must observe the same thing AT-159 does or it scores the one payload
        # that catches silent column-shifting as inert.
        assert body_cells(md, document) != [payload.value, "b"], (
            f"{payload.key}: does not disturb positional cell content"
        )
    else:
        assert live_tokens(md, document) - live_tokens(md, baseline), (
            f"{payload.key}: fires no live token in its emission context"
        )


@pytest.mark.parametrize("payload", NEGATIVE_CONTROLS, ids=lambda p: p.key)
def test_g5_negative_controls_are_inert_before_escaping(payload: P) -> None:
    """G-5 — pins WHY they are dead, so an upstream change cannot pass silently."""
    for md in (VIEWER, DEFAULT):
        assert live_tokens(md, f"- {payload.value}") == {
            "bullet_list_open", "bullet_list_close", "list_item_open", "list_item_close",
        }


# --------------------------------------------------------------------------- #
# The contract — every payload, both clauses
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("payload", ACTIVE_PAYLOADS + NEGATIVE_CONTROLS,
                         ids=lambda p: p.key)
def test_mode_a_neutralises_and_preserves(payload: P) -> None:
    """Clause 1 (grammar) AND clause 2 (fidelity), for Mode A.

    Clause 2 is the one that can fail on entity spoofing: `&vert;` unescaped
    keeps every token `text` while rendering as `|`, so a token-type-only
    assertion scores the attack GREEN.
    """
    escaped = md_safe(payload.value, limit=240)
    document = f"- {escaped}"
    for md in (VIEWER, DEFAULT):
        assert live_tokens(md, document) == {
            "bullet_list_open", "bullet_list_close", "list_item_open", "list_item_close",
        }, f"{payload.key}: live construct survived Mode A"
        assert rendered_text(md, document) == expected_display(payload.value, "A"), (
            f"{payload.key}: rendered text differs from the specified survivor set"
        )


@pytest.mark.parametrize("payload", ACTIVE_PAYLOADS + NEGATIVE_CONTROLS,
                         ids=lambda p: p.key)
def test_mode_b_neutralises_and_preserves(payload: P) -> None:
    """Same two clauses for Mode B, in the code span its caller emits."""
    document = f"- `{md_code(payload.value)}`"
    for md in (VIEWER, DEFAULT):
        assert live_tokens(md, document) == {
            "bullet_list_open", "bullet_list_close", "list_item_open",
            "list_item_close", "code_inline",
        }, f"{payload.key}: Mode B lost its span or opened a construct"
        cooked = "".join(
            t.content for t in _walk(md.parse(document)) if t.type == "code_inline"
        )
        assert cooked == expected_display(payload.value, "B")


# --------------------------------------------------------------------------- #
# Escape-set properties
# --------------------------------------------------------------------------- #


def test_backslash_is_escaped_first_and_ampersand_second() -> None:
    """Ordering is the property `_md_table_cell` existed to provide (D-5).

    `&` sits at index 1 so an entity is escaped exactly once: any later position
    would let an inserted `\\` be re-escaped by the `&` pass.
    """
    assert MD_ESCAPE[0] == "\\"
    assert MD_ESCAPE[1] == "&"
    assert md_safe(r"x\&y", limit=240) == r"x\\\&y"


def test_ampersand_escaping_kills_entity_spoofing() -> None:
    """F1 — the class the token-type oracle structurally could not see."""
    on_disk = md_safe("SYM_A&vert;PASSED", limit=240)
    assert "\\&vert;" in on_disk
    assert rendered_text(DEFAULT, f"- {on_disk}") == "SYM_A&vert;PASSED"


def test_backtick_is_escaped_not_deleted() -> None:
    """F3 — deletion rewrote one symbol as another inside an audit record."""
    assert md_safe("FOO`BAR", limit=240) == r"FOO\`BAR"
    assert rendered_text(VIEWER, f"- {md_safe('FOO`BAR', limit=240)}") == "FOO`BAR"


def test_image_construct_is_dead_only_via_bracket_escaping() -> None:
    """`!` is absent from the set on purpose — this pins WHY that is safe.

    Deleting `[` or `]` from MD_ESCAPE re-enables outbound image requests from
    the exported file, so the dependency is asserted rather than commented.
    """
    assert "!" not in MD_ESCAPE
    assert "[" in MD_ESCAPE and "]" in MD_ESCAPE
    assert live_tokens(DEFAULT, f"- {md_safe('![a](http://evil.com/x.png)', limit=240)}") == {
        "bullet_list_open", "bullet_list_close", "list_item_open", "list_item_close",
    }


# --------------------------------------------------------------------------- #
# The newline collapse — the load-bearing block-starter control (D-10)
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("starter", ["- item", "+ item", "= h", "1) item", "1. item",
                                     "> quote", "# head", "---", "    indented"])
def test_collapse_defuses_block_starters_pushed_onto_a_new_line(starter: str) -> None:
    """COUNTERFACTUAL for the pin: delete the collapse in `_normalise` and this
    goes RED for every case.

    The escape set does NOT contain `-`, `+` or `=`; escaping them would render
    `mac-linked` as `mac\\-linked` at every kebab-case identifier. What actually
    defuses a block starter is that a value cannot reach column 0 — the collapse
    guarantees it, and the caller's literal prefix does the rest.
    """
    hostile = f"benign\n{starter}"
    assert "\n" not in md_safe(hostile, limit=240)
    assert live_tokens(VIEWER, f"- {md_safe(hostile, limit=240)}") == {
        "bullet_list_open", "bullet_list_close", "list_item_open", "list_item_close",
    }


@pytest.mark.parametrize("value", ["- item", "+ item", "= item", "1) item", "---"])
def test_leading_block_starter_is_defused_behind_a_list_marker(value: str) -> None:
    """A-43 — the collapse alone is NOT sufficient when the prefix is a marker.

    The original ruling was that a non-empty literal prefix keeps the value out
    of column 0. True for `| ` and `# `; false for `- `, which is a real
    emission shape (`f"- {md_safe(path)}"`). Measured before the fix, behind
    a `- ` prefix: `1) item` opened an ordered list, `---` emitted an `hr`, and
    `- item` opened a NESTED list whose marker was consumed — so the reader saw
    `item` while the file said `- item`.

    Both clauses matter here. The third case opens nothing, so a grammar-only
    assertion scored it inert while the display silently lost two characters.
    """
    document = f"- {md_safe(value, limit=240)}"
    assert live_tokens(VIEWER, document) == {
        "bullet_list_open", "bullet_list_close", "list_item_open", "list_item_close",
    }, "a block construct survived at the head of the value"
    assert rendered_text(VIEWER, document) == value, "the value lost its leading token"


def test_interior_hyphen_is_never_escaped() -> None:
    """The reason the whole-set escape was rejected: every kebab-case identifier
    in the report would acquire visible noise. `mac-linked` is real
    (`report_service.py:987`)."""
    assert md_safe("mac-linked", limit=240) == "mac-linked"
    assert md_safe("a-b-c", limit=240) == "a-b-c"


def test_u2028_is_dropped_although_it_is_not_a_control_character() -> None:
    """U+2028 is category `Zl`, so a Cc/Cf-only filter misses it — measured.

    It displays as a line break the bytes do not contain, which is the deception
    the finding named. This case is why `_DROP_CATEGORIES` carries `Zl`/`Zp`.
    """
    assert unicodedata.category(" ") == "Zl"
    assert md_safe("a b", limit=240) == f"a{LOSS_MARKER}b"
    assert md_code("a b") == f"a{LOSS_MARKER}b"


@pytest.mark.parametrize("ch", ["‮", "​", "﻿", "⁦", "",
                                " ", " "])
def test_deceptive_characters_are_replaced_visibly_not_silently(ch: str) -> None:
    """A dropped character must be SEEN. RLO reverses a displayed filename; ZWSP
    makes two distinct symbol names render identically in a symbol↔address
    record. Silent removal would hide both."""
    assert md_safe(f"a{ch}b", limit=240) == f"a{LOSS_MARKER}b"
    assert LOSS_MARKER in md_code(f"a{ch}b")


# --------------------------------------------------------------------------- #
# Caps, empties, fail-closed
# --------------------------------------------------------------------------- #


def test_mode_a_truncation_boundary_pair() -> None:
    """The fixture crosses the cap by exactly one — a fixture UNDER the limit is
    the batch-60 failure (every test passed with the guard deleted)."""
    assert TRUNCATION_MARKER not in md_safe("x" * 240, limit=240)
    assert TRUNCATION_MARKER in md_safe("x" * 241, limit=240)


def test_limit_is_required_and_keyword_only() -> None:
    """Every Mode-A site states its own cap; there is no inheritable default.

    A shared 240 default silently truncated ~20 fields whose upstream bounds
    differ (an `issue.message` is scrubbed at 500; an NTFS basename reaches 255).
    """
    with pytest.raises(TypeError):
        md_safe("x")           # type: ignore[call-arg]
    with pytest.raises(TypeError):
        md_safe("x", 240)      # type: ignore[misc]


def test_mode_b_never_truncates() -> None:
    """A cap on a Mode-B value would fire on one machine and not another — the
    value is an absolute path whose length depends on the operator's home
    directory and temp-root depth, which is a machine-dependent golden."""
    long_path = "/" + "d" * 4000 + "/a.s19"
    assert md_code(long_path) == long_path
    assert TRUNCATION_MARKER not in md_code(long_path)


@pytest.mark.parametrize("label,value", [
    ("astral", "MK\U0001F600\U0001D400x"),          # 4-byte planes
    ("nbsp", "MK x"),                            # Zs, NOT dropped
    ("combining", "MKéx"),                      # base + combining acute
    ("cjk", "MK校验x"),
    ("rtl-text", "MKمرحباx"),                          # RTL letters, not an override
])
def test_tc382_unicode_that_is_not_deceptive_survives_intact(
    label: str, value: str
) -> None:
    """TC-382 — the classes that must SURVIVE, not the ones that must be dropped.

    The deception classes (`Cc`/`Cf`/`Zl`/`Zp`) are covered above. This is the
    other half, and it is the half that catches an over-broad filter: a NBSP is
    `Zs` and a combining acute is `Mn`, so a filter written as "drop anything
    category-C-ish" would silently mangle ordinary international text.

    Phase 4 recorded this as a gap: the original battery had only the deceptive
    characters, so an over-broad filter would have passed every case.
    """
    escaped = md_safe(value, limit=240)
    assert rendered_text(VIEWER, f"- {escaped}") == expected_display(value, "A"), (
        f"{label}: legitimate text was altered"
    )
    assert LOSS_MARKER not in escaped, f"{label}: dropped as if it were deceptive"


def test_tc382_a_large_value_is_bounded_without_scanning_it_whole() -> None:
    """TC-382's size boundary, at a size that could actually show a cost.

    The original case was 10 000 characters — three orders of magnitude under
    anything interesting, which is the batch-60 "fixture 2.8x under the limit"
    failure in miniature. `md_safe` clamps at `limit * 8` BEFORE normalising, so
    a 2 MB value costs a bounded slice, not four full-string passes.
    """
    huge = "a|b" * 700_000          # ~2.1 MB, ~8750x the cap
    out = md_safe(huge, limit=240)
    assert len(out) <= 240 * 2 + len(TRUNCATION_MARKER)
    assert out.endswith(TRUNCATION_MARKER)


def test_tc381_none_renders_as_text_not_as_an_empty_cell() -> None:
    """TC-381's `None` case — a field that is absent, not empty.

    `md_safe(None)` yields the literal `"None"`, which is deliberate: a cell that
    silently went blank would be indistinguishable from a field the report simply
    does not carry. Pinned so the behaviour is a decision rather than an accident
    of `str()`.
    """
    assert md_safe(None, limit=240) == "None"
    assert md_code(None) == "None"


def test_tc398_truncation_never_orphans_an_escape() -> None:
    """TC-398 — truncation runs BEFORE escaping, so a cut cannot split a pair.

    If the order were reversed, cutting at the cap could leave a trailing `\\`
    with nothing to escape, and the reader would see a stray backslash — or
    worse, the escape would consume the following structural character.

    Checked at every offset around the boundary, and on a value made ENTIRELY of
    escapable characters so every cut position lands on one.
    """
    for length in range(238, 246):
        out = md_safe("|" * length, limit=240)
        body = out[: -len(TRUNCATION_MARKER)] if out.endswith(TRUNCATION_MARKER) else out
        assert not body.endswith("\\"), f"length {length}: orphaned backslash"
        # Every backslash must be followed by the character it escapes — an
        # equal count of `\` and `\|` means no backslash stands alone.
        assert body.count("\\") == body.count("\\|"), (
            f"length {length}: a backslash escapes nothing"
        )
        assert rendered_text(VIEWER, f"- {out}").count("|") == min(length, 240)


def test_truncation_marker_is_distinct_from_the_validation_one() -> None:
    """Two markers exist. A test importing the wrong one is a false GREEN, so
    the difference is pinned and merging them must be a conscious act."""
    from s19_app.validation.model import _TRUNCATION_MARKER as VALIDATION_MARKER

    assert TRUNCATION_MARKER != VALIDATION_MARKER


@pytest.mark.parametrize("value", ["", "   ", "\n\t"])
def test_both_modes_render_the_empty_marker(value: str) -> None:
    """Mode B included — otherwise the report emits a bare `` `` `` span."""
    assert md_safe(value, limit=240) == EMPTY_MARKER
    assert md_code(value) == EMPTY_MARKER


def test_a_value_of_only_format_characters_is_not_empty() -> None:
    """A zero-width-only value renders the loss marker, NOT `(empty)`.

    Deliberate: `(empty)` would say "the field had no content", while the field
    actually held characters chosen to be invisible. The marker keeps that
    visible to whoever reads the record.
    """
    assert md_safe("​", limit=240) == LOSS_MARKER
    assert md_code("​") == LOSS_MARKER


def test_escaping_failure_propagates_and_is_never_swallowed() -> None:
    """FAIL-CLOSED (D-18). Correct today only because there is a single write
    sink; this makes it a requirement, so a later `except Exception: return
    str(value)` "robustness" patch is a test failure rather than a silent
    bypass of the entire control."""

    class Hostile:
        def __str__(self) -> str:
            raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        md_safe(Hostile(), limit=240)
    with pytest.raises(RuntimeError):
        md_code(Hostile())


def test_bytes_render_without_reopening_the_grammar() -> None:
    """`str(b"\\x00")` yields a backslash — safe only because `\\` is escaped
    first, which is the same ordering property D-5 relies on."""
    assert live_tokens(VIEWER, f"- {md_safe(b'a`b', limit=240)}") == {
        "bullet_list_open", "bullet_list_close", "list_item_open", "list_item_close",
    }


# --------------------------------------------------------------------------- #
# Shared HTML report style system — R-RPT-THEME.1 .. R-RPT-THEME.11
# --------------------------------------------------------------------------- #


def test_r_rpt_theme_1_pure_stdlib_leaf_no_logging_or_tui() -> None:
    """R-RPT-THEME.1: report_style.py imports only stdlib modules excluding logging."""
    import ast
    import pathlib
    import sys

    src_path = (
        pathlib.Path(__file__).resolve().parents[1]
        / "s19_app"
        / "tui"
        / "services"
        / "report_style.py"
    )
    assert src_path.is_file(), "report_style.py must exist"
    tree = ast.parse(src_path.read_text(encoding="utf-8"), filename=str(src_path))
    allowed = set(sys.stdlib_module_names) - {"logging"}
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                imported_roots.add(root)
                assert root in allowed, f"forbidden import in report_style.py: {alias.name}"
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, f"relative import forbidden in report_style.py (level={node.level})"
            assert node.module, "empty ImportFrom module forbidden"
            root = node.module.split(".")[0]
            imported_roots.add(root)
            assert root in allowed, f"forbidden from-import in report_style.py: {node.module}"
    for forbidden in ("logging", "textual", "rich", "s19_app"):
        assert forbidden not in imported_roots


def test_r_rpt_theme_2_calm_dark_screen_and_print_paper_light() -> None:
    """R-RPT-THEME.2: default HTML emits Calm Dark screen + Paper Light print CSS."""
    import re
    from s19_app.tui.services import report_style as rs

    doc = rs.render_html_document(title="A2B Report", body_html="<p>Ready.</p>")
    assert doc.startswith("<!DOCTYPE html>")
    assert "<script" not in doc.lower()
    assert "http://" not in doc.lower()
    assert "https://" not in doc.lower()
    assert "xmlns=" not in doc.lower()
    assert re.search(r"\bon[a-z]+\s*=", doc, re.I) is None

    style = doc.split("<style>", 1)[1].split("</style>", 1)[0]
    screen_css, print_css = style.split("@media print", 1)
    for token in ("#0a0e1b", "#0f1525", "#e9e9e9", "#91abec", "color-scheme: dark"):
        assert token in screen_css, f"missing Calm Dark token {token} in screen CSS"
    for ptoken in (
        "color-scheme: light",
        "#ffffff",
        "#0f172a",
        "#0f766e",
        "#b45309",
        "#b91c1c",
        "#1d4ed8",
        "print-color-adjust: exact",
    ):
        assert ptoken in print_css, f"missing Paper Light print token {ptoken}"


def test_r_rpt_theme_3_light_default_screen_paper_light() -> None:
    """R-RPT-THEME.3: light_default=True emits Paper Light root tokens outside @media print."""
    from s19_app.tui.services import report_style as rs

    dark_doc = rs.render_html_document(title="Dark", body_html="<p>Dark.</p>", light_default=False)
    light_doc = rs.render_html_document(title="Light", body_html="<p>Light.</p>", light_default=True)
    assert "<script" not in light_doc.lower()

    dark_screen = dark_doc.split("<style>", 1)[1].split("@media print", 1)[0]
    light_screen, light_print = light_doc.split("<style>", 1)[1].split("@media print", 1)

    assert "color-scheme: light" not in dark_screen
    assert "color-scheme: light" in light_screen
    assert "--bg: #ffffff" in light_screen
    assert "--text: #0f172a" in light_screen
    for hue in ("#0f766e", "#b45309", "#b91c1c", "#1d4ed8"):
        assert hue in light_screen
    # Light root block must cascade AFTER Calm Dark :root tokens
    assert light_screen.index("--bg: #0a0e1b") < light_screen.index("--bg: #ffffff")
    assert "print-color-adjust: exact" in light_print

    # F-13: light_default=True + compact_css=True overrides compact short tokens & stays <= 4096 B
    cl_doc = rs.render_html_document(
        title="CompactLight", body_html="<p>Ok.</p>", light_default=True, compact_css=True
    )
    cl_style = cl_doc.split("<style>", 1)[1].split("</style>", 1)[0]
    assert len(cl_style.encode("utf-8")) <= 4096
    cl_screen = cl_style.split("@media print", 1)[0]
    assert "--tx:#0f172a" in cl_screen
    assert "--sf:#ffffff" in cl_screen
    assert "--bg: #ffffff" in cl_screen


def test_r_rpt_theme_4_canonical_utc_timestamp() -> None:
    """R-RPT-THEME.4: format_report_utc normalizes aware, naive, and None timestamps."""
    import re
    from datetime import datetime, timedelta, timezone, tzinfo
    from s19_app.tui.services import report_style as rs

    class _NullOffsetTZ(tzinfo):
        def utcoffset(self, dt):
            return None
        def dst(self, dt):
            return None
        def tzname(self, dt):
            return None

    assert rs.REPORT_BODY_UTC_FORMAT == "%Y-%m-%d %H:%M:%S UTC"
    aware_neg = datetime(2026, 12, 15, 6, 42, 8, tzinfo=timezone(timedelta(hours=-5)))
    assert rs.format_report_utc(aware_neg) == "2026-12-15 11:42:08 UTC"
    aware_utc = datetime(2026, 12, 15, 11, 42, 8, tzinfo=timezone.utc)
    assert rs.format_report_utc(aware_utc) == "2026-12-15 11:42:08 UTC"
    naive = datetime(2026, 12, 15, 11, 42, 8)
    assert rs.format_report_utc(naive) == "2026-12-15 11:42:08 UTC"
    null_tz = datetime(2026, 12, 15, 11, 42, 8, tzinfo=_NullOffsetTZ())
    assert rs.format_report_utc(null_tz) == "2026-12-15 11:42:08 UTC"
    before = datetime.now(timezone.utc) - timedelta(seconds=2)
    now_str = rs.format_report_utc(None)
    after = datetime.now(timezone.utc) + timedelta(seconds=2)
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC", now_str)
    parsed = datetime.strptime(now_str, rs.REPORT_BODY_UTC_FORMAT).replace(tzinfo=timezone.utc)
    assert before <= parsed <= after


def test_r_rpt_theme_5_escape_html_and_limits() -> None:
    """R-RPT-THEME.5: escape_html scrubs XSS, control/surrogate categories, and limits."""
    from s19_app.tui.services import report_style as rs

    assert rs.escape_html(None) == ""
    assert rs.escape_html("<script>alert('x')</script>") == (
        "&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;"
    )
    assert rs.escape_html('a"b&c') == "a&quot;b&amp;c"
    assert rs.escape_html("a\r\nb\tc") == "a  b c"
    # Dropped categories Cc, Cf (RLO), Cs (lone surrogate), Zl, Zp -> U+FFFD
    scrubbed = rs.escape_html("x\x00\u202e\ud800\u2028\u2029y")
    assert scrubbed == "x\ufffd\ufffd\ufffd\ufffd\ufffdy"
    # preserve_newlines keeps \n and \t while still replacing other Cc like \x07
    multi = rs.escape_html("line1\r\n\tline2\x07end", preserve_newlines=True)
    assert multi == "line1\n\tline2\ufffdend"
    # Limits: positive truncates to limit + "...", non-positive returns ""
    assert rs.escape_html("abcdef", limit=3) == "abc..."
    assert rs.escape_html("abc", limit=3) == "abc"
    assert rs.escape_html("abc", limit=0) == ""
    assert rs.escape_html("abc", limit=-5) == ""
    # Huge input with small limit remains bounded and fast
    huge = ("a" * 200_000) + "<script>"
    assert rs.escape_html(huge, limit=10) == ("a" * 10) + "..."


def test_r_rpt_theme_5_sanitize_extra_css_blocks_breakout_and_urls() -> None:
    """R-RPT-THEME.5: sanitize_extra_css neutralizes nested style breakouts and external CSS."""
    from s19_app.tui.services import report_style as rs

    hostile = (
        "</st</styleyle><script>alert(1)</script>\n"
        "</STYLE\t><img src=x onerror=1>\n"
        "@import url(https://evil.test/a.css);\n"
        "@\\69 mport 'https:\\2f\\2f evil.test/esc.css';\n"
        "body { background: \\75 rl('file:///etc/passwd'); width: expr\\65 ssion(alert(1)); }\n"
        ".d { background: url(data:text/css,evil); }\n"
        ".x { content: '//evil.test/c'; }\n"
        "/* a *//* b */ .ok-parent > .ok-child { color: var(--ok); }\n"
        ".ctrl { content: 'x\x00\u202e\ud800y'; }\n"
    )
    safe = rs.sanitize_extra_css(hostile)
    low = safe.lower()
    assert "</style" not in low
    assert "<script" not in low
    assert "<" not in safe
    assert "@import" not in low
    assert "@\\69" not in low
    assert "url(" not in low
    assert "\\75" not in low
    assert "expression(" not in low
    assert "expr\\65" not in low
    assert "http://" not in low
    assert "https://" not in low
    assert "\\2f\\2f" not in low
    assert "file://" not in low
    assert "data:" not in low
    assert "//evil" not in low
    import re
    assert re.search(r"(?<!\*)//(?!\*)", low) is None
    # Adjacent comments & valid child combinator survive; UTF-8 encoding succeeds
    assert "/* a *//* b */" in safe
    assert ".ok-parent > .ok-child" in safe
    assert "\ufffd\ufffd\ufffd" in safe
    safe.encode("utf-8")

    doc = rs.render_html_document(title="T", body_html="<p>Ok.</p>", extra_css=hostile)
    doc.encode("utf-8")
    assert doc.lower().count("</style>") == 1
    assert "<script" not in doc.lower()
    assert "http://" not in doc.lower()
    assert "https://" not in doc.lower()


def test_r_rpt_theme_6_chrome_builders_escape_and_normalize() -> None:
    """R-RPT-THEME.6: header, TOC, KPI, pill, callout, and footer escape and validate."""
    from s19_app.tui.services import report_style as rs

    hdr = rs.render_report_header(
        eyebrow="<eb>",
        title="Title & <script>",
        meta_items=[("File", 'a"b<c>')],
        stamp_text="OK <1>",
        stamp_tone='err" onclick="alert(1)',
    )
    assert "&lt;eb&gt;" in hdr
    assert "Title &amp; &lt;script&gt;" in hdr
    assert "a&quot;b&lt;c&gt;" in hdr
    assert "stamp-neutral" in hdr
    assert "onclick" not in hdr

    hdr_plain = rs.render_report_header(eyebrow="EB", title="Plain")
    assert "header-meta" not in hdr_plain
    assert "status-stamp" not in hdr_plain

    assert rs.render_toc([]) == ""
    toc_def = rs.render_toc([("!!!", "BlankSlug")])
    assert '<span class="toc-label">Sections</span>' in toc_def
    assert 'href="#sec-item"' in toc_def
    toc = rs.render_toc(
        [("runs", "Diff Runs"), ("javascript:alert(1)", "<b>Bad</b>"), ("123", "Num")],
        label="Jump <here>",
    )
    assert 'href="#runs"' in toc
    assert 'href="#sec-javascript-alert-1"' in toc
    assert 'href="#sec-123"' in toc
    assert "&lt;b&gt;Bad&lt;/b&gt;" in toc
    assert "Jump &lt;here&gt;" in toc

    assert rs.render_kpi_strip([]) == ""
    kpi = rs.render_kpi_strip([
        rs.KpiCard("Changed", "25 B", "5 runs", "warn"),
        rs.KpiCard("<Bad>", "1", "", "bogus-tone"),
    ])
    assert "kpi-warn" in kpi
    assert "kpi-neutral" in kpi
    assert "&lt;Bad&gt;" in kpi

    assert rs.render_pill("PASS", "ok", glyph="✓") == '<span class="pill pill-ok">✓ PASS</span>'
    assert rs.render_pill("MAP", "kind") == '<span class="pill pill-kind">MAP</span>'
    bad_pill = rs.render_pill("<b>X</b>", "not-a-tone", glyph="<")
    assert "pill-neutral" in bad_pill
    assert "&lt;b&gt;X&lt;/b&gt;" in bad_pill

    co = rs.render_callout("Refusals <1>", "<p>None.</p>", tone="not-valid")
    assert "callout-info" in co
    assert "Refusals &lt;1&gt;" in co

    assert rs.render_footer([]) == ""
    assert rs.render_footer(["", ""]) == ""
    ft = rs.render_footer(["s19_app", "", "2026-12-15 11:42:08 UTC", "<end>"])
    assert "<footer class=\"report-footer\">" in ft
    assert ft.count("<span>") == 3
    assert "&lt;end&gt;" in ft


def test_r_rpt_theme_7_stacked_bar_svg_and_edge_cases() -> None:
    """R-RPT-THEME.7: stacked SVG bar escapes labels, whitelists classes, handles 0/NaN."""
    from s19_app.tui.services import report_style as rs

    html_bar = rs.render_stacked_bar_svg(
        [
            rs.BarSegment("A2L", 24, "svg-a2l"),
            rs.BarSegment("MAC", 6, "svg-mac"),
            rs.BarSegment("<Bad>", 0, 'svg-ok" onload="alert(1)'),
        ],
        total_label="30 B <all>",
        aria_label="Coverage <bar>",
    )
    assert "<svg " in html_bar
    assert "xmlns=" not in html_bar.lower()
    assert "onload" not in html_bar.lower()
    assert 'class="svg-a2l" x="0.00" y="0" width="480.00"' in html_bar
    assert 'class="svg-mac" x="480.00" y="0" width="120.00"' in html_bar
    assert 'class="svg-muted-bar"' in html_bar
    assert "A2L: 24 (80.0%)" in html_bar
    assert "MAC: 6 (20.0%)" in html_bar
    assert "&lt;Bad&gt;" in html_bar
    assert "30 B &lt;all&gt;" in html_bar
    assert "Coverage &lt;bar&gt;" in html_bar

    zero_bar = rs.render_stacked_bar_svg(
        [
            rs.BarSegment("Empty", 0, "svg-ok"),
            rs.BarSegment("Neg", -10, "svg-err"),
            rs.BarSegment("Nan", float("nan"), "svg-warn"),  # type: ignore[arg-type]
            rs.BarSegment("Inf", float("inf"), "svg-info"),  # type: ignore[arg-type]
            rs.BarSegment("Bool", True, "svg-ok"),  # type: ignore[arg-type]
        ],
        total_label="0 B",
    )
    assert 'aria-label="Breakdown"' in zero_bar
    assert "svg-track" in zero_bar
    assert "NaN" not in zero_bar
    # Huge integer count (F-17) must not raise OverflowError
    huge_bar = rs.render_stacked_bar_svg([rs.BarSegment("Huge", 10**400, "svg-ok")])
    assert 'class="svg-ok"' in huge_bar


def test_r_rpt_theme_7_limit_gauge_svg_overflow_and_edges() -> None:
    """R-RPT-THEME.7: limit gauge shows overflow cues, single-value mode, and guards huge/NaN."""
    from s19_app.tui.services import report_style as rs

    over_hi = rs.render_limit_gauge_svg(
        lo=0.0, hi=100.0, val_a=40.0, val_b=120.0, unit="Nm<x>", symbol="T_ENG<1>"
    )
    assert 'aria-label="Limit gauge for T_ENG&lt;1&gt;"' in over_hi
    assert "<title>T_ENG&lt;1&gt; (Nm&lt;x&gt;)</title>" in over_hi
    assert 'class="svg-span"' in over_hi
    assert '<circle class="svg-dot-err"' in over_hi
    assert '<circle class="svg-dot-ok"' not in over_hi
    assert "&gt;" in over_hi
    assert "xmlns=" not in over_hi.lower()
    assert "NaN" not in over_hi

    over_lo = rs.render_limit_gauge_svg(
        lo=0.0, hi=100.0, val_a=None, val_b=-10.0, ext_lo=-20.0, ext_hi=120.0, symbol="P_MIN"
    )
    assert '<circle class="svg-dot-err"' in over_lo
    assert "&lt;" in over_lo
    assert "svg-rail-ext" in over_lo

    in_range_single = rs.render_limit_gauge_svg(
        lo=0.0, hi=100.0, val_a=None, val_b=50.0, symbol=""
    )
    assert 'aria-label="Limit gauge for parameter"' in in_range_single
    assert "svg-dot-ok" in in_range_single
    assert "svg-span" not in in_range_single

    only_a = rs.render_limit_gauge_svg(lo=0.0, hi=100.0, val_a=25.0, val_b=None, symbol="ONLY_A")
    assert "svg-dot-a" in only_a
    assert "svg-dot-ok" not in only_a

    # Huge finite span where hi - lo overflows float64, plus extreme overflow vs tiny span (F-16)
    huge = rs.render_limit_gauge_svg(
        lo=-1e308, hi=1e308, val_a=0.0, val_b=1e308, symbol="F64_SPAN"
    )
    assert "<svg " in huge
    assert "NaN" not in huge
    assert "inf" not in huge.lower()

    extreme_hi = rs.render_limit_gauge_svg(
        lo=0.0, hi=1e-100, val_a=0.0, val_b=1e300, symbol="EXTREME"
    )
    assert 'cx="168.9"' in extreme_hi
    extreme_lo = rs.render_limit_gauge_svg(
        lo=0.0, hi=1e-100, val_a=0.0, val_b=-1e300, symbol="EXTREME"
    )
    assert 'cx="11.1"' in extreme_lo

    # Equal / inverted / non-finite limits or both values missing -> neutral span
    for bad in (
        rs.render_limit_gauge_svg(lo=10.0, hi=10.0, val_a=10.0, val_b=10.0),
        rs.render_limit_gauge_svg(lo=20.0, hi=10.0, val_a=15.0, val_b=15.0),
        rs.render_limit_gauge_svg(lo=float("nan"), hi=100.0, val_a=1.0, val_b=2.0),
        rs.render_limit_gauge_svg(lo=0.0, hi=float("inf"), val_a=1.0, val_b=2.0),
        rs.render_limit_gauge_svg(lo=0.0, hi=100.0, val_a=None, val_b=float("nan")),
        rs.render_limit_gauge_svg(lo=None, hi=None, val_a=1.0, val_b=2.0),
    ):
        assert "<svg" not in bad
        assert "NaN" not in bad


def test_r_rpt_theme_8_diverging_heatmap_and_edge_cases() -> None:
    """R-RPT-THEME.8: diverging heatmap classifies deltas symmetrically and preserves values."""
    from s19_app.tui.services import report_style as rs

    assert rs.render_diverging_heatmap(title="Empty", values=[], deltas=[]) == ""

    hm = rs.render_diverging_heatmap(
        title="Torque <Map>",
        subtitle="Sub <1>",
        x_headers=["1000", "<2000>"],
        y_headers=["20%"],
        values=[[10.0, 20.0, 30.0], [40.0, 50.0]],
        deltas=[[-10.0, -2.0, 0.0], [3.0, 5.0]],
        unit="Nm<u1>",
    )
    assert 'class="hm-card"' in hm
    assert '<table class="hm-tbl">' in hm
    assert "<th>Nm&lt;u1&gt;</th>" in hm
    assert "Torque &lt;Map&gt;" in hm
    assert "&lt;2000&gt;" in hm
    # Short headers synthesized cleanly
    assert "X2" in hm
    assert "Y1" in hm
    # F-15: bind exact cell value/delta pairs to exact classes (kills sign-flip mutant)
    assert '<td class="hm-neg2"><span class="hm-val">10</span><span class="hm-delta">-10</span></td>' in hm
    assert '<td class="hm-neg1"><span class="hm-val">20</span><span class="hm-delta">-2</span></td>' in hm
    assert '<td class="hm-zero"><span class="hm-val">30</span><span class="hm-delta">0</span></td>' in hm
    assert '<td class="hm-pos1"><span class="hm-val">40</span><span class="hm-delta">+3</span></td>' in hm
    assert '<td class="hm-pos2"><span class="hm-val">50</span><span class="hm-delta">+5</span></td>' in hm

    # All-zero / epsilon / Inf / CDFX no-baseline mode + default Y / X corner
    no_base = rs.render_diverging_heatmap(
        title="CDFX Map",
        x_headers=["X0", "X1", "X2"],
        y_headers=["Y0"],
        values=[[42.5, float("nan"), 7.0]],
        deltas=[[None, float("inf"), 1e-15]],
    )
    assert "<th>Y / X</th>" in no_base
    assert '<td class="hm-zero"><span class="hm-val">42.5</span><span class="hm-delta">—</span></td>' in no_base
    assert '<td class="hm-zero"><span class="hm-val">7</span><span class="hm-delta">0</span></td>' in no_base
    assert "NaN" not in no_base


def test_r_rpt_theme_9_details_and_css_status_filter() -> None:
    """R-RPT-THEME.9: details cards and zero-JS CSS filters preserve underscores and print layout."""
    from s19_app.tui.services import report_style as rs

    open_card = rs.render_details_card(
        summary_html="<span>Blocked item</span>",
        body_html="<p>Reason.</p>",
        tone="err",
        open_by_default=True,
        status_attr="parse_error",
    )
    closed_card = rs.render_details_card(
        summary_html="<span>Ready item</span>",
        body_html="<p>Ok.</p>",
        tone="ok",
        open_by_default=False,
        status_attr="ready",
    )
    assert '<details class="item-card card-err" open data-status="parse_error">' in open_card
    assert '<details class="item-card card-ok" data-status="ready">' in closed_card
    assert " open" not in closed_card.split(">", 1)[0]

    # Hostile status_attr is scrubbed; empty after scrub omits data-status
    scrub_card = rs.render_details_card(
        summary_html="<span>X</span>", body_html="<p>Y</p>", status_attr='!!!"'
    )
    assert "data-status" not in scrub_card

    css_empty, html_empty = rs.render_status_filter(
        group_id="mac", options=[], items_html="<p>Keep</p>"
    )
    assert css_empty == ""
    assert html_empty == "<p>Keep</p>"

    # F-14: first- and second-order ID collisions ("err", "err!", "err-2") stay unique
    flt_css, flt_html = rs.render_status_filter(
        group_id="mac_1",
        options=[
            rs.FilterOption("all", "All", 3, False, ()),
            rs.FilterOption("err", "Parse <Err>", 1, False, ("parse_error",)),
            rs.FilterOption("err!", "Alias Err", 1, False, ("alias_changed",)),
            rs.FilterOption("err-2", "Other Err", 1, False, ("other_err",)),
        ],
        items_html=open_card + closed_card,
    )
    assert "<script" not in (flt_css + flt_html).lower()
    assert 'class="filter-group"' in flt_html
    assert 'class="filter-items"' in flt_html
    assert '<span class="filter-label">Filter</span>' in flt_html
    assert "Parse &lt;Err&gt;" in flt_html
    # Single default fallback checks option 0 exactly once
    assert flt_html.count(" checked>") == 1
    assert 'id="flt-mac-1-all" checked>' in flt_html
    # All 4 emitted radio IDs are distinct
    import re
    emitted_ids = re.findall(r'id="(flt-[^"]+)"', flt_html)
    assert len(emitted_ids) == 4
    assert len(set(emitted_ids)) == 4
    # Underscore status tokens survive in CSS selectors
    assert '[data-status="parse_error"]' in flt_css
    assert '[data-status="alias_changed"]' in flt_css
    # Print rules restore native table-row and details display types
    assert "@media print" in flt_css
    assert "tr[data-status] { display: table-row !important; }" in flt_css
    assert "details[data-status] { display: block !important; }" in flt_css


def test_r_rpt_theme_10_hue_census_excludes_new_browser_hexes() -> None:
    """R-RPT-THEME.10: every hex literal in report_style.py passes the hue census."""
    from tests import test_tui_patch_json as tpj
    from s19_app.tui.services import report_style as rs

    assert rs.REPORT_BASE_CSS
    claimed = {c.lower() for c in tpj._CLAIMED_HUES.values()}
    excluded = {c.lower() for c in tpj._EXCLUDED_LITERALS}
    assert not (claimed & excluded), f"claimed and excluded overlap: {claimed & excluded}"
    tpj.test_tc079_5c_hue_census_is_complete()


def test_r_rpt_theme_11_css_byte_budgets_and_lf_only() -> None:
    """R-RPT-THEME.11: CSS stylesheets stay under UTF-8 ceilings with LF-only newlines."""
    from s19_app.tui.services import report_style as rs

    min_bytes = len(rs.REPORT_MINIMAL_CSS.encode("utf-8"))
    base_bytes = len(rs.REPORT_BASE_CSS.encode("utf-8"))
    assert 0 < min_bytes <= 4096, f"REPORT_MINIMAL_CSS too large: {min_bytes} B"
    assert 0 < base_bytes <= 14336, f"REPORT_BASE_CSS too large: {base_bytes} B"
    assert "\r" not in rs.REPORT_MINIMAL_CSS
    assert "\r" not in rs.REPORT_BASE_CSS
    assert "\r" not in rs.REPORT_LIGHT_ROOT_CSS

    compact_doc = rs.render_html_document(
        title="Flow", body_html="<p>Line1\r\nLine2</p>", extra_css=".x{color:red}\r\n", compact_css=True
    )
    assert "\r" not in compact_doc
    compact_style = compact_doc.split("<style>", 1)[1].split("</style>", 1)[0]
    assert len(compact_style.encode("utf-8")) <= 4096
    for required in (
        "#0a0e1b", "@media print", "#ffffff", "#0f172a",
        ".pill-ok", ".callout-err", ".report-header", ".kpi-grid", "table.data", ".trunc-banner", ".report-footer",
    ):
        assert required in compact_style, f"compact CSS missing {required}"
        assert required in rs.REPORT_BASE_CSS, f"base CSS missing {required}"


# ---------------------------------------------------------------------------
# R-RPT-THEME.38 / .39 / .40 — Cross-cutting 11-report (+ flow-a2b) parity,
# security, HTML5, canonical UTC, ASD-STE100 brevity, and batch invariants
# ---------------------------------------------------------------------------


def _render_all_12_html_reports(tmp_path: Path) -> dict[str, str]:
    """Generate all 11 canonical report families plus flow-a2b HTML with hostile payloads."""
    from datetime import datetime, timezone
    from pathlib import Path
    from s19_app.compare import ComparisonResult, ImageRef, diff_mem_maps
    from s19_app.tui.services.a2l_compare_service import compare_a2l_files
    from s19_app.tui.services.mac_compare_service import compare_mac_files
    from s19_app.tui.changes.model import ChangeSummaryEntry, CheckRunEntry, CheckRunResult
    from s19_app.tui.models import ProjectVariantSet, VariantDescriptor
    from s19_app.tui.services import artifact_diff_report_service as adrs
    from s19_app.tui.services import before_after_service as bas
    from s19_app.tui.services import check_report_service as crs
    from s19_app.tui.services import diff_report_service as drs
    from s19_app.tui.services import flow_execution_service as fes
    from s19_app.tui.services import flow_fused_report_service as ffrs
    from s19_app.tui.services import flow_report_service as frs
    from s19_app.tui.services import report_service as rsvc
    from s19_app.tui.services.cdfx_import_service import (
        reconcile_cdfx_with_a2l,
    )
    from s19_app.tui.services.cdfx_reader import parse_cdfx_file
    from s19_app.tui.services.flow_model import (
        A2BBlock,
        BLOCK_STATUS_OK,
        BlockResult,
        FLOW_STATUS_OK,
        Flow,
        FlowContext,
        REPORT_FMT_BOTH,
        ReportBlock,
        SourceBlock,
        parse_a2b_binding,
    )
    from s19_app.tui.services.full_calibration_compare_service import (
        CalibrationSetSpec,
        compare_full_calibration_sets,
    )
    from s19_app.tui.services.variant_execution_service import VariantExecutionResult

    at = datetime(2026, 12, 15, 11, 42, 8, tzinfo=timezone.utc)
    clock = lambda: at
    hostile = "<script>alert(1)</script>\u202e"

    # 1. Project Summary HTML
    proj_dir = tmp_path / "p_proj"
    proj_dir.mkdir()
    p_vset = ProjectVariantSet(
        project_name=f"proj_{hostile}",
        variants=(VariantDescriptor("v1", proj_dir / "a.s19", "s19"),),
        active_id="v1",
    )
    p_res = VariantExecutionResult(variant_id="v1", status="ok", mem_map={0x1000: 0x3C})
    p_html = rsvc.generate_project_report_html(
        proj_dir, [p_res], rsvc.ReportOptions(context_bytes=0), variant_set=p_vset, now_fn=clock
    ).read_text(encoding="utf-8")

    # 2. A2B Image Diff HTML & 3. Before-After HTML
    map_a = {0x1000: 0x01, 0x1001: 0x02}
    map_b = {0x1000: 0x01, 0x1001: 0xFF}
    runs, stats = diff_mem_maps(map_a, map_b)
    comp = ComparisonResult(
        image_a=ImageRef(label=f"a_{hostile}.s19", path=str(tmp_path / "a.s19"), source_kind="file"),
        image_b=ImageRef(label="b.s19", path=str(tmp_path / "b.s19"), source_kind="file"),
        runs=runs,
        stats=stats,
    )
    ab_dir = tmp_path / "p_ab"
    ab_dir.mkdir()
    ab_html = drs.generate_diff_report_html(
        comp, mem_map_a=map_a, mem_map_b=map_b, dest_input=str(ab_dir), now_fn=clock
    ).path.read_text(encoding="utf-8")

    ba_dir = tmp_path / "p_ba"
    ba_dir.mkdir()
    prov = drs.BeforeAfterProvenance(
        original_path=tmp_path / "orig.s19",
        saved_path=tmp_path / "patched.s19",
        applied_at_utc="2026-12-15 11:00:00 UTC",
        change_doc_path=tmp_path / "chg.json",
    )
    ba_html = drs.generate_diff_report_html(
        comp, mem_map_a=map_a, mem_map_b=map_b, dest_input=str(ba_dir),
        provenance=prov, filename_stem=bas._BEFORE_AFTER_REPORT_STEM, now_fn=clock,
    ).path.read_text(encoding="utf-8")

    # 4. Check Report HTML (with real parsed A2L so <details> disclosure renders)
    from s19_app.tui.a2l_parse import parse_a2l_file

    examples_dir = Path(__file__).resolve().parent.parent / "examples" / "case_00_public"
    real_a2l = parse_a2l_file(examples_dir / "ASAP2_Demo_V161.a2l")
    chk_res = CheckRunResult(
        source_path=tmp_path / "gate.chk.json",
        timestamp_utc="2026-12-15 11:42:08 UTC",
        variant_id="",
        aggregates={"passed": 1, "failed": 1, "uncheckable": 0},
        entries=[
            CheckRunEntry("bytes", 0x1000, 0x1001, (0x01,), (0x01,), "pass", "symbol", "ASAM.C.SCALAR.UBYTE.IDENTICAL"),
            CheckRunEntry("bytes", 0x013A00, 0x013A01, (0x02,), (0xFF,), "fail", "direct", None, "MISMATCH", hostile),
        ],
        issues=[],
    )
    chk_html = crs.generate_check_report_html(
        chk_res, a2l_data=real_a2l, spec_name=f"gate_{hostile}.chk.json", image_name="ecu.s19", generated_at=at
    )

    # 5. MAC Diff HTML (hostile symbol injected — F-11 non-vacuous)
    import dataclasses as _dc
    mac_dir = tmp_path / "p_mac"
    mac_dir.mkdir()
    mac_a = mac_dir / "a.mac"
    mac_b = mac_dir / "b.mac"
    mac_a.write_text("SYM_MOVED = 00001000\nSYM_KEEP = 00003000\n", encoding="utf-8")
    mac_b.write_text("SYM_MOVED = 00002000\nSYM_KEEP = 00003000\n", encoding="utf-8")
    mac_res = compare_mac_files(mac_a, mac_b)
    mac_res = _dc.replace(
        mac_res,
        rows=(_dc.replace(mac_res.rows[0], name=f"SYM_{hostile}"), *mac_res.rows[1:]),
    )
    mac_html = adrs.generate_mac_diff_report_html(mac_res, dest_input=str(mac_dir), clock=clock).path.read_text(encoding="utf-8")

    # 6. A2L Diff HTML (hostile symbol injected — F-11 non-vacuous)
    a2l_dir = tmp_path / "p_a2l"
    a2l_dir.mkdir()
    a2l_res = compare_a2l_files(
        examples_dir / "ASAP2_Demo_V161.a2l",
        examples_dir / "ASAP2_Demo_V171.a2l",
    )
    a2l_res = _dc.replace(
        a2l_res,
        rows=(_dc.replace(a2l_res.rows[0], name=f"SYM_{hostile}"), *a2l_res.rows[1:]),
    )
    a2l_html = adrs.generate_a2l_diff_report_html(a2l_res, dest_input=str(a2l_dir), clock=clock).path.read_text(encoding="utf-8")

    # 7. CDFX Import HTML (hostile source_label injected — F-11 non-vacuous)
    from tests.test_report_hub_service import _build_cdfx_plan
    from s19_app.tui.a2l_parse import parse_a2l_file

    cdfx_dir = tmp_path / "p_cdfx"
    cdfx_dir.mkdir()
    cdfx_plan = _dc.replace(_build_cdfx_plan(cdfx_dir), source_label=f"cal_{hostile}.cdfx")
    cdfx_a2l = parse_a2l_file(examples_dir / "ASAP2_Demo_V161.a2l")
    cdfx_html = adrs.generate_cdfx_import_report_html(
        cdfx_plan, dest_input=str(cdfx_dir), clock=clock, a2l_data=cdfx_a2l
    ).path.read_text(encoding="utf-8")

    # 8. H2 Full Calibration Release Dossier HTML (Print-First Paper Light, hostile label — F-11)
    h2_dir = tmp_path / "p_h2"
    h2_dir.mkdir()
    h2_s19_a = h2_dir / "base.s19"
    h2_s19_b = h2_dir / "rel.s19"
    h2_s19_a.write_text("S107100001020304DE\nS9030000FC\n", encoding="utf-8")
    h2_s19_b.write_text("S107100001020305DD\nS9030000FC\n", encoding="utf-8")
    h2_res = compare_full_calibration_sets(
        CalibrationSetSpec(h2_s19_a, examples_dir / "ASAP2_Demo_V161.a2l", label=f"setA_{hostile}"),
        CalibrationSetSpec(h2_s19_b, examples_dir / "ASAP2_Demo_V171.a2l", label="setB"),
        base_dir=tmp_path,
    )
    h2_html = adrs.generate_full_cal_compare_report_html(h2_res, dest_input=str(h2_dir), clock=clock).path.read_text(encoding="utf-8")

    # 9. Flow Execution HTML
    flow_html = frs.compose_flow_report_html(
        frs.FlowReportState(
            flow_name=f"flow_{hostile}",
            block_results=[BlockResult(0, "source", BLOCK_STATUS_OK, f"loaded {hostile}")],
        ),
        at,
    )

    # 10. Fused Flow HTML
    fused_html = ffrs.compose_fused_flow_report_html(
        ffrs.FusedFlowReportState(
            flow_name=f"fused_{hostile}",
            status=FLOW_STATUS_OK,
            sections=[
                ffrs.FusedVariantSection(
                    variant_id=f"v_{hostile}",
                    status=FLOW_STATUS_OK,
                    block_results=[BlockResult(0, "source", BLOCK_STATUS_OK, "ok")],
                    image_ranges=[(0x1000, 0x1002)],
                    written_paths=(),
                )
            ],
            n_ok=1,
        ),
        at,
    )

    # 11. Chain-Set HTML
    cs_html = fes.compose_chain_set_report_html(
        fes.ChainSetRunRecord(
            mode="sequential",
            outcomes=[
                fes.ChainRunOutcome(
                    chain=f"lane_{hostile}",
                    template="tpl",
                    status=FLOW_STATUS_OK,
                    block_results=[BlockResult(0, "source", BLOCK_STATUS_OK, "ok")],
                    written_paths=[],
                    inputs=[],
                    started_at=0.0,
                    finished_at=0.1,
                )
            ],
        ),
        f"set_{hostile}",
        at,
    )

    # 12. Flow A2B HTML (hostile filename with <script> + RLO — F-11 non-vacuous)
    a2b_proj = tmp_path / "p_flow_a2b"
    a2b_proj.mkdir()
    hostile_b_name = "b_<script>x\u202e.s19"
    (a2b_proj / "a.s19").write_text("S107100001020304DE\nS9030000FC\n", encoding="utf-8")
    (a2b_proj / hostile_b_name).write_text("S107100001020305DD\nS9030000FC\n", encoding="utf-8")
    ba_bind = parse_a2b_binding("#1")
    bb_bind = parse_a2b_binding(hostile_b_name)
    assert ba_bind is not None and bb_bind is not None
    orig_now = drs._default_now
    drs._default_now = clock
    try:
        fes.run_flow(
            Flow(
                name=f"a2b_{hostile}",
                blocks=[SourceBlock("a.s19"), A2BBlock(ba_bind, bb_bind), ReportBlock(report_format=REPORT_FMT_BOTH)],
            ),
            FlowContext(project_dir=a2b_proj),
        )
    finally:
        drs._default_now = orig_now
    flow_a2b_html = next((a2b_proj / "reports").glob("*-flow-a2b.html")).read_text(encoding="utf-8")

    return {
        "project": p_html,
        "ab_diff": ab_html,
        "before_after": ba_html,
        "check_report": chk_html,
        "mac_diff": mac_html,
        "a2l_diff": a2l_html,
        "cdfx_import": cdfx_html,
        "full_cal_compare": h2_html,
        "flow_run": flow_html,
        "fused_flow": fused_html,
        "chain_set": cs_html,
        "flow_a2b": flow_a2b_html,
    }


def test_r_rpt_theme_38_all_12_reports_theme_print_html5_security_and_widgets(
    tmp_path: Path,
) -> None:
    """R-RPT-THEME.38/1: All 11 report families + flow-a2b satisfy Calm Dark /
    H2 Print-First, @media print, version stamps, HTML5 nesting, zero scripts /
    handlers / external URLs / bidi, CSS radio filters, and details cards."""
    import re
    from html.parser import HTMLParser
    from s19_app.version import __version__

    docs = _render_all_12_html_reports(tmp_path)
    assert len(docs) == 12

    class _NestingParser(HTMLParser):
        VOID = frozenset({"meta", "br", "hr", "input", "img", "link", "area", "base", "col", "embed", "param", "source", "track", "wbr"})
        def __init__(self) -> None:
            super().__init__()
            self.stack: list[str] = []
            self.errors: list[str] = []
        def handle_starttag(self, tag: str, attrs) -> None:
            if tag not in self.VOID:
                self.stack.append(tag)
        def handle_endtag(self, tag: str) -> None:
            if tag in self.VOID:
                return
            if not self.stack or self.stack[-1] != tag:
                self.errors.append(f"mismatch </{tag}> vs {self.stack[-1:]}")
            else:
                self.stack.pop()

    for name, html_doc in docs.items():
        low = html_doc.lower()
        assert "@media print" in html_doc, name
        assert "<script" not in low, name
        assert "javascript:" not in low, name
        assert re.search(r"\bon[a-z]+\s*=", low) is None, name
        assert "http://" not in low and "https://" not in low, name
        assert "\u202e" not in html_doc, name
        # Non-vacuous XSS + RLO reachability on ALL 12/12 rendered reports (F-11)
        assert "&lt;script&gt;" in html_doc, f"hostile XSS payload never reached {name}"
        assert "\ufffd" in html_doc, f"hostile RLO replacement marker never reached {name}"

        style_part = html_doc.split("<style>", 1)[1].split("</style>", 1)[0]
        screen_css, print_css = style_part.split("@media print", 1)
        if name == "full_cal_compare":
            assert "color-scheme: light" in screen_css and "#ffffff" in screen_css, name
            assert f"Engine: s19_app {__version__}" in html_doc, name
        else:
            assert "#0a0e1b" in screen_css, name
            assert "#ffffff" in print_css and "#0f172a" in print_css, name
            assert f"Tool version: {__version__}" in html_doc, name

        p = _NestingParser()
        p.feed(html_doc)
        assert not p.errors and not p.stack, (name, p.errors, p.stack)

    for dense in ("cdfx_import", "check_report", "a2l_diff", "mac_diff"):
        assert 'type="radio"' in docs[dense] and 'class="filter-group"' in docs[dense], dense
    for det in ("cdfx_import", "check_report", "mac_diff", "full_cal_compare"):
        assert "<details" in docs[det], det
    # Progressive disclosure semantics: check_report opens failed entries & collapses passed entries
    chk_details = re.findall(r"<details[^>]*>", docs["check_report"])
    assert any('data-status="fail"' in d and " open" in d for d in chk_details), chk_details
    assert any('data-status="pass"' in d and " open" not in d for d in chk_details), chk_details


def test_r_rpt_theme_39_all_12_reports_canonical_utc_and_ste100_copy(
    tmp_path: Path,
) -> None:
    """R-RPT-THEME.39/1: All 12 rendered HTML reports emit canonical UTC
    generated timestamps, zero ISO T..Z generated stamps (while Before-After
    preserves caller ISO applied_at_utc verbatim), and <= 20-word STE100 prose."""
    import re
    from datetime import datetime, timezone
    from s19_app.tui.services import before_after_service as bas, diff_report_service as drs
    from s19_app.tui.services.compare_service import ImageSource, SOURCE_EXTERNAL, compare_images

    docs = _render_all_12_html_reports(tmp_path)
    iso_re = re.compile(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\b")
    for name, html_doc in docs.items():
        assert "2026-12-15 11:42:08 UTC" in html_doc, name
        assert not iso_re.search(html_doc), f"ISO T..Z found in {name}"
        for tag in ("h1", "h2", "h3", "h4", "p"):
            for raw in re.findall(rf"<{tag}[^>]*>(.*?)</{tag}>", html_doc, flags=re.S):
                clean = re.sub(r"<[^>]+>", " ", raw).strip()
                if not clean:
                    continue
                for sentence in re.split(r"[.!?]+", clean):
                    words = [w for w in sentence.strip().split() if w]
                    assert len(words) <= 20, f"{name} <{tag}> > 20 words: {sentence!r}"

    # Verify Before-After preserves caller-provided ISO T..Z applied_at_utc verbatim (F-11)
    iso_dir = tmp_path / "ba_iso_check"
    iso_dir.mkdir()
    fa = iso_dir / "a.s19"
    fb = iso_dir / "b.s19"
    fa.write_text("S107100001020304DE\nS9030000FC\n", encoding="utf-8")
    fb.write_text("S107100001020305DD\nS9030000FC\n", encoding="utf-8")
    diff_res = compare_images(
        ImageSource(SOURCE_EXTERNAL, "a.s19", fa),
        ImageSource(SOURCE_EXTERNAL, "b.s19", fb),
    )
    iso_prov = bas.BeforeAfterProvenance(
        original_path=fa,
        saved_path=fb,
        applied_at_utc="2026-12-15T11:00:00Z",
        change_doc_path=iso_dir / "p.chg.json",
    )
    ba_iso_res = drs.generate_diff_report_html(
        diff_res,
        mem_map_a={0x1000: 1, 0x1001: 2, 0x1002: 3, 0x1003: 4},
        mem_map_b={0x1000: 1, 0x1001: 2, 0x1002: 3, 0x1003: 5},
        dest_input=str(iso_dir),
        provenance=iso_prov,
        now_fn=lambda: datetime(2026, 12, 15, 11, 42, 8, tzinfo=timezone.utc),
    )
    assert ba_iso_res.path is not None
    ba_iso_html = ba_iso_res.path.read_text(encoding="utf-8")
    assert "2026-12-15 11:42:08 UTC" in ba_iso_html
    assert "2026-12-15T11:00:00Z" in ba_iso_html


def test_r_rpt_theme_40_whole_batch_invariants_purity_and_allowlist() -> None:
    """R-RPT-THEME.40/1: Staging allowlist, binary-only writes, hub/style AST
    purity (stdlib-only report_style.py + zero UI/logging imports in hub), and
    hue completeness census all hold cleanly."""
    import ast
    import sys
    from pathlib import Path
    from tests import test_b99_staging, test_report_document_bytes, test_tui_patch_json

    assert "generate_project_report_html" in test_b99_staging._FINAL_NAME_ALLOWLIST[
        "s19_app/tui/services/report_service.py"
    ]
    test_b99_staging.test_tc_b99_13_no_final_name_replace_outside_placement()
    test_report_document_bytes.test_at193_no_accounting_module_writes_in_text_mode()
    test_tui_patch_json.test_tc079_5c_hue_census_is_complete()

    root = Path(__file__).resolve().parent.parent
    forbidden = {"textual", "rich", "insight_style", "logging"}
    for rel in (
        "s19_app/tui/services/report_hub_service.py",
        "s19_app/tui/services/report_style.py",
    ):
        src = (root / rel).read_text(encoding="utf-8")
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert forbidden.isdisjoint(alias.name.split(".")), (rel, alias.name)
                    if rel.endswith("report_style.py"):
                        assert alias.name.split(".")[0] in sys.stdlib_module_names, alias.name
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    assert forbidden.isdisjoint(node.module.split(".")), (rel, node.module)
                for alias in node.names:
                    assert forbidden.isdisjoint(alias.name.split(".")), (rel, alias.name)
                if rel.endswith("report_style.py"):
                    assert node.level == 0 and node.module is not None, rel
                    assert node.module.split(".")[0] in sys.stdlib_module_names, node.module


