"""Bounded offline template discovery. No LLM, external network or labels."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
from ipaddress import ip_address
import re

from .structured import parse_structured

MAX_TOKENS = 128
MAX_CANDIDATES = 64
SIMILARITY = 0.72
# One ordered masking pass: don't mutate placeholder names.
MASKS = re.compile(
    r'(?P<TIME>\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?\b)'
    r'|(?P<UUID>\b[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\b)'
    r'|(?P<IP>(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]))'
    r'|(?P<EMAIL>\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b)'
    r'|(?P<HEX>\b0x[0-9a-fA-F]+\b)'
    r'|(?P<PATH>(?<!\w)/(?:[^\s,;:()\[\]<>]+))'
    r'|(?P<NUM>(?<![\w])[-+]?\d+(?:\.\d+)?(?![\w]))'
)


def mask_text(message: str) -> list[str]:
    def mask(match):
        kind=match.lastgroup
        if kind=="IP":
            try:
                ip_address(match.group())
            except ValueError:
                return match.group()
        return f"<{kind}>"
    # Limit input and tokens before similarity comparisons.
    text=MASKS.sub(mask,message[:65536])
    result=text.split()
    return result[:MAX_TOKENS]+(["<TRUNCATED>"] if len(result)>MAX_TOKENS else [])


def _is_mask(token: str) -> bool:
    return bool(re.fullmatch(r"<(?:TIME|UUID|IP|EMAIL|HEX|PATH|NUM|VAR|TRUNCATED)>",token))


@dataclass
class Cluster:
    cluster_id: int
    format: str
    tokens: list[str]
    sample_indices: list[int]


def discover_templates(samples: list[str], *, force_text: bool=False) -> dict:
    """Single-pass deterministic clustering, bounded by 64 candidates/length.

    Structured keys are sorted and grouped by exact shape, never positional
    values. Text uses typed masking and same-length high-similarity merging.
    Results are exploratory, not executable parsing rules.
    """
    clusters: list[Cluster]=[]
    exact: dict[tuple,int]={}
    buckets: dict[int,list[int]]=defaultdict(list)
    assignments=[]
    for index,message in enumerate(samples):
        try:
            if force_text:
                raise ValueError("text-only evaluation")
            fmt,fields=parse_structured(message)
            tokens=sorted(fields)
        except (ValueError, TypeError, UnicodeError):
            fmt,tokens="text",mask_text(message)
        key=(fmt,*tokens)
        match=exact.get(key)
        if match is None and fmt=="text" and len(tokens)>=3:
            best_score=0.0
            for candidate in buckets[len(tokens)][:MAX_CANDIDATES]:
                prior=clusters[candidate].tokens
                # Same typed masks count only if equal; generic wildcards do
                # not supply evidence for a merge. Require at least two
                # matching static tokens to prevent all-variable grouping.
                equal=sum(a==b for a,b in zip(prior,tokens) if a!="<VAR>")
                static=sum(a==b and not _is_mask(a) for a,b in zip(prior,tokens))
                score=equal/len(tokens)
                if static>=2 and score>=SIMILARITY and score>best_score:
                    best_score,match=score,candidate
            if match is not None:
                prior=clusters[match].tokens
                clusters[match].tokens=[a if a==b else "<VAR>" for a,b in zip(prior,tokens)]
        if match is None:
            match=len(clusters)
            clusters.append(Cluster(match,fmt,tokens.copy(),[]))
            if fmt=="text":
                buckets[len(tokens)].append(match)
        exact[key]=match
        clusters[match].sample_indices.append(index)
        assignments.append(match)
    return {
        "algorithm":"ULPF_BOUNDED_TEMPLATE_V1",
        "assignments":assignments,
        "templates":[{"template_id":c.cluster_id,"format":c.format,
                      "template":" ".join(c.tokens) if c.format=="text" else " · ".join(f"{key}=<VALUE>" for key in c.tokens),
                      "count":len(c.sample_indices),"sample_indices":c.sample_indices}
                     for c in clusters],
    }
