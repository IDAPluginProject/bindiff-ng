"""Help and filtering for the matching algorithm browser. No Qt dependency."""

import math
import operator
import shlex
from functools import lru_cache


def _info(category, description, requirements, limitations, usage,
          architecture="All"):
    return dict(category=category, description=description,
                requirements=requirements, limitations=limitations,
                usage=usage, architecture=architecture)


_CODE = "Same instruction set"
_ARM = "AArch64"
_CFG = "Control flow"
_CG = "Call graph"
_BYTES = "Instruction bytes in both exports."
_BLOCKS = "Basic blocks and control-flow edges."
_CALLS = "A call graph in both exports."
_SITES = "Matched callers with recorded call sites."
_RAW = "Function bytes and a nontrivial body unless position-independent."
_FUNCTIONS = {
    "name hash matching": _info(
        "Symbol", "Checks canonical symbol names, including demangled names.",
        "Real names on both sides. Imported symbols need no body.",
        "A name copied from a previous comparison can reinforce a mistake.",
        "Use early for symbolized builds. Disable to measure structural evidence alone."),
    "hash matching": _info(
        "Bytes", "Compares function bytes with address normalization on AArch64.",
        _RAW, "Repeated wrappers can share bytes but call different targets.",
        "Find unchanged code before trying looser comparisons.", _CODE),
    "hash matching (with callees)": _info(
        _CG, "Combines function bytes with signatures of its call targets.",
        _RAW + " Call targets distinguish copies.",
        "A changed helper can change the signature of its caller.",
        "Run before ordinary byte matching to distinguish similar wrappers.", _CODE),
    "hash matching (callees inlined)": _info(
        "Bytes", "Substitutes small helpers at call sites before comparing code.",
        "Position-independent code and recoverable helper bodies.",
        "Large or unresolved helpers cannot be expanded in the same way.",
        "Try when the compiler outlined repeated instruction sequences.", _ARM),
    "subgroup forwarding": _info(
        _CG, "Passes unmatched local groups to the next function step.",
        "An enabled step immediately after this one and candidates on both sides.",
        "Never claims a direct match. Smaller groups can also produce false matches.",
        "Place before address sequence to try local ranks before global ranks."),
    "code similarity": _info(
        "Bytes", "Compares normalized instruction sequences after expanding small helpers.",
        "Position-independent instructions. Similarity candidates need at least four words.",
        "Near ties fail the mutual best-match test. Identical copies can pair by order.",
        "Run before positional steps to recover similar code after small edits. "
        "Subgroup forwarding also works when code cannot be compared.",
        "AArch64 for similarity, all architectures for forwarding"),
    "edges flowgraph MD index": _info(
        _CG, "Compares both endpoint functions of a call by their internal graph shapes.",
        _CALLS + " Function flow graphs supply the indices.",
        "Repeated caller and callee shapes can produce the same pair of indices.",
        "Identify a distinctive call between two recognizable function bodies."),
    "edges callgraph MD index": _info(
        _CG, "Compares calls by their structural position in the call graph.",
        _CALLS, "Shallow call paths provide little context.",
        "Look for calls embedded in stable chains of callers."),
    "edges proximity MD index": _info(
        _CG, "Compares local call neighborhoods up to two levels away.",
        _CALLS, "Functions with repeating local neighborhoods can tie.",
        "Try when changes further away disrupt whole-graph indices."),
    "relaxed MD index matching": _info(
        _CG, "Compares local incoming and outgoing call structure without global levels.",
        _CALLS, "Common caller and callee counts offer weak evidence.",
        "Try after directional graph matching when call depth has changed."),
    "call graph neighbour assignment": _info(
        _CG, "Assigns competing pairs together to maximize agreement among matched neighbors.",
        "At least three agreeing neighbors and a smaller-to-larger instruction ratio of at least 0.5.",
        "Skips components larger than 256 candidates on either side.",
        "Run late so earlier steps supply enough anchors."),
    "instruction count": _info(
        "Size", "Groups functions by total instruction count.",
        "At least one basic block per candidate.",
        "Many unrelated short functions have equal length.",
        "Break ties in groups already narrowed by other steps.", _CODE),
    "address sequence": _info(
        "Position", "Ranks remaining functions by instruction count and address order.",
        "Nonempty bodies and compatible flow-graph indices.",
        "Adding or moving functions can shift the ranks.",
        "Use late for groups that still follow the same layout."),
    "loop count matching": _info(
        "Loops", "Groups functions by the number of loops.",
        "At least one detected loop.", "Unrolling and loop fusion change the count.",
        "Separate loop-heavy functions from similar candidates with fewer loops."),
    "call sequence matching(exact)": _info(
        _CG, "Compares the block level and position of calls inside paired callers.",
        _SITES, "Moving a call within its block can break the correspondence.",
        "Use when a caller retained its scheduling and control flow."),
    "call sequence matching(topology)": _info(
        _CG, "Compares calls by block level within paired callers.",
        _SITES, "Several calls at the same level can be indistinguishable.",
        "Try when calls moved within a block."),
    "call sequence matching(sequence)": _info(
        "Position", "Ranks remaining call targets by call-site order in paired callers.",
        _SITES, "One inserted call can shift many later pairings.",
        "Enable cautiously for stable call lists and review the resulting pairs."),
}

_BASIC = {
    "edges prime product": _info(
        _CFG, "Combines the mnemonic prime products at both ends of an edge.",
        "A noncircular control-flow edge and decoded instructions.",
        "Different endpoint products can yield the same sum.",
        "Find adjacent blocks after instruction scheduling changes.", _CODE),
    "hash matching (4 instructions minimum)": _info(
        "Bytes", "Compares block byte signatures.", _BYTES + " At least four instructions.",
        "Relocation changes can alter raw bytes.",
        "Start with longer unchanged blocks.", _CODE),
    "call reference matching": _info(
        _CG, "Compares sequences of calls to previously matched functions.",
        "At least one call and matches for all its targets.",
        "An unresolved target can prevent the block from qualifying.",
        "Identify blocks by their distinctive helper calls."),
    "relaxed MD index matching": _info(
        _CFG, "Compares local predecessor and successor structure without block levels.",
        _BLOCKS, "Repeated branch shapes often look alike.",
        "Try when an earlier edit changed the depth of a block."),
    "edges Lengauer Tarjan dominated": _info(
        "Loops", "Pairs loop back edges identified through dominance.",
        "A back edge to a dominating block.",
        "Irreducible loops can lack a single dominating header.",
        "Anchor both ends of a loop after its body changes."),
    "loop entry matching": _info(
        "Loops", "Finds loop headers at the targets of back edges.",
        "A detected back edge.", "Multiple loops can leave several candidate headers.",
        "Align the start of a loop that gained or lost body blocks."),
    "self loop matching": _info(
        "Loops", "Finds blocks that branch back to themselves.",
        "A direct self-edge.", "Splitting a loop across blocks removes the self-edge.",
        "Locate tight single-block loops."),
    "entry point matching": _info(
        _CFG, "Aligns the entry blocks of paired functions.",
        "An identified function entry.", "A new entry stub may lead to different code.",
        "Anchor the start of a function before walking successors."),
    "exit point matching": _info(
        _CFG, "Finds terminal blocks with no outgoing edges.",
        "Blocks with no successors.", "Multiple returns can produce several candidates.",
        "Anchor a common epilogue."),
    "instruction count matching": _info(
        "Size", "Compares block lengths in instructions.", "Decoded instructions.",
        "Short blocks frequently share the same count.",
        "Break ties among blocks with similar positions.", _CODE),
    "jump sequence matching": _info(
        "Position", "Distinguishes repeated block MD indices by occurrence order.",
        "Block graph indices and a stable traversal order.",
        "A reordered branch can shift subsequent occurrences.",
        "Use late for repeated branches with matching layout."),
}

for _steps, _unit in ((_FUNCTIONS, "function"), (_BASIC, "block")):
    _steps["string references" + (" matching" if _unit == "block" else "")] = _info(
        "Strings", f"Compares string references in each {_unit} using a combined signature.",
        "At least one exported string reference.",
        "Localization changes strings and shared messages can produce ties.",
        "Find error-handling code with distinctive diagnostic text.")

for _key, _unit, _minimum in [
    ("prime signature matching", "function", "Decoded mnemonics."),
    ("prime matching (4 instructions minimum)", "block", "At least four instructions."),
    ("prime matching (0 instructions minimum)", "block", "No minimum block length."),
]:
    (_FUNCTIONS if _unit == "function" else _BASIC)[_key] = _info(
        "Instructions", f"Multiplies a prime for each mnemonic in the {_unit}, ignoring order.",
        _minimum, "Different operands can yield the same signature.",
        "Try after instruction reordering. Check short matches carefully.", _CODE)

for _direction, _origin in [("top down", "entries"), ("bottom up", "exits")]:
    for _graph, _category, _req in [("flowgraph", _CFG, _BLOCKS), ("callGraph", _CG, _CALLS)]:
        _subject = ("the internal graph of each function" if _category == _CFG
                    else "each function’s position among callers and callees")
        _FUNCTIONS[f"MD index matching ({_graph} MD index, {_direction})"] = _info(
            _category, f"Compares {_subject} using levels from graph {_origin}.",
            _req, "An inserted branch or call can shift levels.",
            f"Try when paths near {_origin} are stable.")
    for _label, _subject in [("edges MD index", "edges"), ("MD index matching", "blocks")]:
        _BASIC[f"{_label} ({_direction})"] = _info(
            _CFG, f"Compares the position of {_subject} using levels from function {_origin}.",
            _BLOCKS, "Branches at the same depth can tie.",
            f"Align {_subject} near unchanged {_origin}.")

_FEATURES = {
    "imports/v1": ("Compares imported API sets by Jaccard overlap.",
                   "Common APIs give weak evidence.", "Find functions using distinctive APIs."),
    "prototype/v1": ("Compares canonical return and parameter types.",
                     "Inferred types can differ between builds.", "Try when type information survives."),
    "frame/v1": ("Compares 16-byte stack size buckets and argument and local counts.",
                 "Register allocation can shift stack size.", "Split ties with distinctive stack layouts."),
    "callee-sequence/v1": ("Compares ordered prototypes of called functions.",
                           "Call reordering changes the key.", "Recognize thin wrappers."),
    "constants/v1": ("Compares distinct folded constants with absolute value above 255.",
                     "Small literals are excluded.", "Find functions with distinctive numeric constants."),
    "mnemonic-histogram/v1": ("Compares mnemonic frequency vectors by cosine.",
                              "Instruction order is lost.", "Try after instruction scheduling changes."),
    "asm2vec/v1": ("Compares learned assembly vectors by cosine.",
                    "Vectors from unrelated models are incompatible.",
                    "Use embeddings produced with a shared model."),
}


def describe(name: str) -> dict:
    """Return an independent record, including custom metadata producers."""
    scope, _, key = name.partition(": ")
    if scope == "function" and key.startswith("feature "):
        feature = key[len("feature "):]
        description, limits, usage = _FEATURES.get(feature, (
            "Compares a user-supplied function feature.",
            "Producer versions and metrics must agree.", "Use with your own metadata producer."))
        return _info("Metadata", description, f"Both metadata sidecars must supply {feature}.",
                     limits, usage, _CODE if feature in ("asm2vec/v1", "mnemonic-histogram/v1")
                     else "All")
    entry = (_FUNCTIONS if scope == "function" else _BASIC).get(key)
    if entry:
        return entry.copy()
    return _info("Other", name, "Check the originating engine version.",
                 "No local description is available.", "Inspect the original comparison.")


_OPERATORS = {"=": operator.eq, "==": operator.eq, "!=": operator.ne,
              "<": operator.lt, ">": operator.gt, "<=": operator.le, ">=": operator.ge}


def _numeric(value, expression):
    if value is None:
        return False
    if ".." in expression:
        low, high = map(float, expression.split(".."))
        return math.isfinite(low) and math.isfinite(high) and low <= value <= high
    op = next((o for o in ("<=", ">=", "==", "!=", "<", ">", "=")
               if expression.startswith(o)), "=")
    target = float(expression.removeprefix(op))
    return math.isfinite(target) and _OPERATORS[op](value, target)


def _fuzzy(term, text):
    # Bound gaps to keep short queries from matching arbitrary letters
    # scattered across a long description.
    if term in text:
        return True
    if len(term) < 3:
        return False
    for start, char in enumerate(text):
        if char == term[0]:
            segment = iter(text[start + 1:start + len(term) * 2])
            if all(c in segment for c in term[1:]):
                return True
    return False


@lru_cache(maxsize=64)
def _tokens(query):
    return tuple(shlex.split(query.casefold()))


def matches_query(query: str, row: dict) -> bool:
    """AND the words and typed column predicates. Invalid input matches nothing."""
    try:
        for token in _tokens(query):
            field, sep, term = token.partition(":")
            if not sep:
                if not any(_fuzzy(token, row[k].casefold()) for k in ("name", "description")):
                    return False
            elif not term:
                return False
            elif field in ("confidence", "priority", "matches", "time", "share", "calls", "downstream"):
                if not _numeric(row.get(field), term):
                    return False
            elif field in ("enabled", "changed"):
                if term not in ("true", "false") or row[field] != (term == "true"):
                    return False
            elif field in ("category", "preset", "name", "architecture", "description"):
                if term not in row[field].casefold():
                    return False
            else:
                return False
        return True
    except ValueError:
        return False
