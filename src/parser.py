"""Hierarchical parser for IOS-style running-configs.

Cisco configuration is a tree, not a list of lines::

    line vty 0 4
     transport input telnet

Flattening it loses the fact that ``transport input telnet`` belongs to
``line vty 0 4`` and nowhere else. This module rebuilds that tree so a rule can
say "inside every ``line vty`` block" instead of "anywhere in the file".

The parser is intentionally small and lossless for the common IOS/Aruba/Arista
style: a line's parent is the block header above it with *less* indentation.
It does not interpret commands — it only records structure, so it stays usable
for any platform that uses indented child lines.

Blank lines and ``!`` separators are dropped. ``banner`` blocks are consumed
whole, so banner text that happens to look like configuration cannot create a
phantom block or satisfy a rule.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

#: Scope value meaning "evaluate at top level (indent 0) only".
SCOPE_GLOBAL = "global"

#: Header text used for the synthetic global block in evidence messages.
GLOBAL_LABEL = "<global>"

_BANNER = re.compile(r"^banner\s+\S+\s+(?P<delimiter>\S+)")


@dataclass(frozen=True, slots=True)
class ConfigLine:
    """One configuration line: source line number, stripped text, indent depth."""

    number: int
    text: str
    indent: int


@dataclass(frozen=True, slots=True)
class ConfigBlock:
    """A block header plus everything indented beneath it."""

    header: ConfigLine
    #: Every descendant line, flattened, in file order (excludes the header).
    body: tuple[ConfigLine, ...] = ()
    #: Direct child blocks, for callers that want to walk the tree.
    children: tuple[ConfigBlock, ...] = ()

    @property
    def name(self) -> str:
        return self.header.text

    @property
    def lines(self) -> tuple[str, ...]:
        return tuple(line.text for line in self.body)

    @property
    def subtree_text(self) -> str:
        """Header and all descendants as text, for regex evaluation."""
        return "\n".join([self.header.text, *(line.text for line in self.body)])


@dataclass(frozen=True, slots=True)
class ConfigDocument:
    """A parsed configuration: top-level lines, blocks, and the raw text."""

    text: str
    #: Lines at indent 0 (block headers included).
    global_lines: tuple[ConfigLine, ...] = ()
    #: Top-level blocks (headers at indent 0 that own child lines).
    blocks: tuple[ConfigBlock, ...] = ()

    @property
    def global_text(self) -> str:
        return "\n".join(line.text for line in self.global_lines)

    def find(self, scope: str) -> tuple[ConfigBlock, ...]:
        """Every block whose header matches ``scope`` (case-insensitive regex)."""
        pattern = re.compile(scope, re.IGNORECASE)
        matches: list[ConfigBlock] = []

        def walk(blocks: tuple[ConfigBlock, ...]) -> None:
            for block in blocks:
                if pattern.search(block.header.text):
                    matches.append(block)
                walk(block.children)

        walk(self.blocks)
        return tuple(matches)

    def header_tops(self) -> tuple[tuple[ConfigBlock, ...], tuple[str, ...]]:
        """Blocks that are headers, plus every top-level line."""
        return self.blocks, tuple(line.text for line in self.global_lines)

    @property
    def headers(self) -> tuple[str, ...]:
        """Every block header, in file order (handy for diagnostics)."""
        found: list[str] = []

        def walk(blocks: tuple[ConfigBlock, ...]) -> None:
            for block in blocks:
                found.append(block.header.text)
                walk(block.children)

        walk(self.blocks)
        return tuple(found)


def _banner_closer(text: str) -> tuple[str, ...] | None:
    """Closing suffixes for an opening ``banner`` line, or None if inline.

    Cisco accepts a single-character delimiter (``banner motd #``) and the
    ``^C`` style, and both a multi-line body and an inline one. Returning a
    tuple of acceptable suffixes means the body scan stops on either form.
    """
    match = _BANNER.match(text)
    if not match:
        return None

    token = match.group("delimiter")
    remainder = text[match.end() :].strip()
    candidates = (token,) if len(token) == 1 else (token, token[0])

    if remainder.endswith(candidates):
        return None  # inline banner: nothing left to skip
    return candidates


def parse_config(text: str) -> ConfigDocument:
    """Parse a running-config into a :class:`ConfigDocument`."""
    normalised = text.replace("\r\n", "\n").replace("\r", "\n")
    raw_lines = normalised.split("\n")

    entries: list[ConfigLine] = []
    index = 0
    while index < len(raw_lines):
        raw = raw_lines[index]
        stripped = raw.strip()
        if not stripped or stripped.startswith("!"):
            index += 1
            continue

        entries.append(
            ConfigLine(
                number=index + 1,
                text=stripped,
                indent=len(raw) - len(raw.lstrip()),
            )
        )

        delimiter = _banner_closer(stripped)
        if delimiter:
            index += 1
            while index < len(raw_lines):
                body_text = raw_lines[index].strip()
                if body_text and body_text.endswith(delimiter):
                    break
                index += 1
            index += 1  # consume the closing delimiter line
            continue

        index += 1

    roots, _ = _build(entries, 0, 0)
    globals_ = tuple(entry for entry in entries if entry.indent == 0)
    return ConfigDocument(text=normalised, global_lines=globals_, blocks=tuple(roots))


def _build(
    entries: list[ConfigLine],
    index: int,
    min_indent: int,
) -> tuple[list[ConfigBlock], int]:
    """Build the block tree from ``entries`` at ``min_indent``.

    A line is only a *block* (header) when a deeper line follows it. A leaf such
    as ``hostname r1`` is not a block — treating it as one made every top-level
    command look like a scope target — but it still belongs to its parent's body.

    A sibling sits at the header's own indent, which is below ``min_indent``, so
    the loop breaks and the caller takes over. This works for any indent width
    (IOS uses one space; some tools emit two or four).
    """
    blocks: list[ConfigBlock] = []
    while index < len(entries):
        entry = entries[index]
        if entry.indent < min_indent:
            break

        next_index = index + 1
        has_children = next_index < len(entries) and entries[next_index].indent > entry.indent
        if not has_children:
            # Leaf line: belongs to the enclosing body, not a block of its own.
            index += 1
            continue

        body_start = index + 1
        children, index = _build(entries, body_start, entry.indent + 1)
        # Everything between the header and the next sibling is this block's
        # body, so leaf lines and nested headers both keep their place in order.
        body = tuple(entries[body_start:index])
        blocks.append(ConfigBlock(header=entry, body=body, children=tuple(children)))
    return blocks, index
