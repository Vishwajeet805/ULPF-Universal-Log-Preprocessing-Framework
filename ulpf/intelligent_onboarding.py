"""Offline multi-sample parser authoring with conservative structured signatures."""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from hashlib import sha256
from ipaddress import ip_address
import json
from typing import Any

from pydantic import ValidationError

from .errors import MappingError
from .interoperability import project, validate_ingested_ues
from .mapper import map_event
from .models import UniversalEvent
from .structured import parse_structured, signature_matches, validate_signature
from .template_mining import discover_templates
from .transforms import normalize_action, normalize_transport

AUTHORING_MODE="MULTI_SAMPLE_OFFLINE_V1"
REQUIRED_TARGETS={"@timestamp","event.action","source.ip","destination.ip"}
TARGETS=REQUIRED_TARGETS | {"source.port","destination.port","network.transport","network.application","observer.name"}
ALIASES={
    "@timestamp": {"@timestamp","timestamp","event_time","event_timestamp","time","ts","event.timestamp"},
    "event.action": {"action","decision","verdict","event.action","firewall.action","network.action"},
    "source.ip": {"src","srcip","source_ip","src_ip","source.ip","source.address","client_ip"},
    "destination.ip": {"dst","dstip","dest_ip","destination_ip","dst_ip","destination.ip","destination.address","server_ip"},
    "source.port": {"spt","srcport","source_port","src_port","source.port","client_port"},
    "destination.port": {"dpt","dstport","dest_port","destination_port","dst_port","destination.port","server_port"},
    "network.transport": {"proto","protocol","transport","network.transport","network.protocol"},
    "network.application": {"app","application","service","network.application"},
    "observer.name": {"hostname","host","device_name","observer.name"},
}
# Identity is an exact, explicitly named stable source discriminator; no
# inferred users, IPs, timestamps or allow/deny labels can serve as identity.
IDENTITY_KEYS={"vendor","product","device_type","source_type","log_type","format","schema",
               "schema_version","application","app_name","program","appliance","observer.vendor","observer.product",
               "device.vendor","device.product","source.vendor","source.product"}
TRANSFORMS={"event.action":"normalize_action","network.transport":"normalize_transport",
            "network.application":"normalize_application"}


def fingerprint(obj: Any)->str:
    return sha256(json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode("utf-8")).hexdigest()


def valid_value(target: str,value: Any)->bool:
    try:
        if target=="@timestamp":
            if not isinstance(value,str): return False
            dt=datetime.fromisoformat(value.replace("Z","+00:00"))
            return dt.utcoffset() is not None
        if target in {"source.ip","destination.ip"}:
            return isinstance(value,str) and ip_address(value) is not None
        if target in {"source.port","destination.port"}:
            if type(value) is not int and not (isinstance(value,str) and value.isascii() and value.isdecimal()):
                return False
            return 0<=int(value)<=65535
        if target=="event.action":
            return isinstance(value,str) and normalize_action(value) in {"ALLOW","DENY"}
        if target=="network.transport":
            return type(value) in (str,int) and normalize_transport(value) in {"TCP","UDP","ICMP","ICMPV6"}
        return isinstance(value,str) and bool(value.strip())
    except (ValueError,TypeError,OverflowError,MappingError):
        return False


def _consensus(parsed: list[dict]) -> tuple[list[dict],dict[str,str],list[dict]]:
    if not parsed:
        return [],{},[]
    all_keys=sorted(set().union(*(set(row) for row in parsed)))
    suggested=[]
    by_target=defaultdict(list)
    for key in all_keys:
        name=key.lower().replace("-","_")
        targets=[target for target,aliases in ALIASES.items() if name in aliases]
        if not targets:
            continue
        for target in targets:
            present=sum(key in row for row in parsed)
            valid=sum(key in row and valid_value(target,row[key]) for row in parsed)
            # Empirical support plus alias rule. A score is not a probability.
            detail={"source":key,"target":target,"present":present,"valid":valid,"total":len(parsed),
                    "confidence":round(0.95*valid/len(parsed),3),
                    "eligible":present==valid==len(parsed),
                    "reason":"Exact semantic alias + typed sample validation"}
            suggested.append(detail)
            if detail["eligible"]:
                by_target[target].append(key)
    # No silent tie breaks: even consistent aliases can refer to different endpoints.
    conflicts=[{"target":target,"sources":sorted(keys)} for target,keys in sorted(by_target.items()) if len(keys)>1]
    mappings={keys[0]:target for target,keys in by_target.items() if len(keys)==1}
    return suggested,mappings,conflicts


def analyze_samples(samples: list[str])->dict:
    discovery=discover_templates(samples)
    parsed=[]
    formats=[]
    for sample in samples:
        try:
            fmt,fields=parse_structured(sample)
            formats.append(fmt)
            parsed.append(fields)
        except (ValueError,TypeError,UnicodeError):
            formats.append("text")
    homogeneous=len(parsed)==len(samples) and len(set(formats))==1
    suggestions,mappings,conflicts=_consensus(parsed if homogeneous else [])
    identity=[]
    if homogeneous:
        common=set(parsed[0]).intersection(*(set(r) for r in parsed[1:]))
        for key in sorted(common):
            value=parsed[0][key]
            if (key.lower() in IDENTITY_KEYS and isinstance(value,str) and value.strip() and len(value)<=128
                    and all(ord(c)>=32 for c in value) and all(type(row[key]) is str and row[key]==value for row in parsed)):
                identity.append({"key":key,"value":value,"support":len(parsed)})
    missing=sorted(REQUIRED_TARGETS-set(mappings.values()))
    return {**discovery,"authoring_mode":AUTHORING_MODE,"format_counts":{fmt:formats.count(fmt) for fmt in sorted(set(formats))},
            "sample_count":len(samples),"structured_candidate_supported":homogeneous,
            "suggested_mappings":mappings,"mapping_evidence":suggestions,"mapping_conflicts":conflicts,
            "identity_candidates":identity,"missing_required_targets":missing,
            "candidate_possible":len(samples)>=2 and homogeneous and not missing and bool(identity),
            "auto_activated":False,
            "note":"Template grouping is exploratory. Confidence is rule/sample support, not a probability. "
                   "Only one homogeneous structured network-decision source with a stable identity can become a candidate; "
                   "free text and mixed formats are discovery-only."}


def _sample_key(payload: str)->str:
    try:
        fmt,parsed=parse_structured(payload)
        return fingerprint([fmt,parsed])
    except (ValueError,TypeError,UnicodeError):
        return fingerprint(payload.strip())


def prepare_candidate(spec: dict, controls: list[str]) -> dict:
    """Stateless validation over training, independently supplied holdout, and negative controls.

    Caller validates size constraints and plugin identity, and checks conflicts
    against the current registry. A candidate is never a registered parser.
    """
    training,holdout,negatives=(spec[key] for key in ("training","holdout","negatives"))
    if len(training)<2 or len(holdout)<1 or len(negatives)<2:
        raise ValueError("need two training samples, one holdout, and two negative controls")
    keys=[_sample_key(s) for s in training+holdout+negatives]
    if len(set(keys))!=len(keys):
        raise ValueError("training, holdout and negatives must be semantically distinct")
    analysis=analyze_samples(training)
    if not analysis["structured_candidate_supported"]:
        raise ValueError("candidate needs a single structured format")
    identities={item["key"]:item["value"] for item in analysis["identity_candidates"]}
    identity_key=spec["identity_key"]
    if identity_key not in identities:
        raise ValueError("select a stable explicit identity field from the analyzed samples")
    mappings=spec["mappings"]
    if (not mappings or not set(mappings.values())<=TARGETS or
            len(mappings.values())!=len(set(mappings.values())) or
            not REQUIRED_TARGETS<=set(mappings.values())):
        raise ValueError("one-to-one supported mappings with timestamp, action and both endpoint IPs are required")
    if identity_key in mappings:
        raise ValueError("identity discriminator cannot be consumed as a normalized event field")
    fmt,_=parse_structured(training[0])
    signature={"format":fmt,"identity_key":identity_key,"identity_value":identities[identity_key],
               "required_fields":sorted(set(mappings)|{identity_key})}
    validate_signature(signature)
    detection={"confidence":0.85,"structured_signature":signature,"rules":{}}
    config={"mapping_version":"1.0.0","extension_namespace":spec["plugin_id"],
            "defaults":{"event.category":"network","event.type":"connection",
                        "observer.vendor":spec["vendor"],"observer.product":spec["product"]},"fields":{}}
    for key,target in mappings.items():
        rule={"target":target,"required":True}
        if target in TRANSFORMS:
            rule["transform"]=TRANSFORMS[target]
        elif target in {"source.port","destination.port"}:
            rule["cast"]="integer"
        config["fields"][key]=rule
    results=[]
    previews=[]
    for group,samples in (("training",training),("holdout",holdout)):
        for i,payload in enumerate(samples):
            try:
                if not signature_matches(signature,payload):
                    raise ValueError("signature mismatch")
                _,fields=parse_structured(payload)
                if any(not valid_value(target,fields[key]) for key,target in mappings.items()):
                    raise ValueError("selected field lacks valid typed values")
                mapped,trace=map_event(fields,config)
                # Use the same strict model, digest and independent projection validators
                # as actual ingestion/exports. IDs are marked preview-only.
                event=UniversalEvent.model_validate({**mapped,"event_id":"evt_preview",
                      "raw":{"event_id":"raw_preview","payload":payload,"sha256":sha256(payload.encode()).hexdigest()},
                      "provenance":{"parser_id":spec["plugin_id"],"parser_version":"1.0.0",
                      "mapping_version":"1.0.0","detection_confidence":0.85,
                      "detection_evidence":["structured_signature"],"field_trace":trace}},strict=True)
                normalized=validate_ingested_ues(event)
                for target in ("ecs","ocsf"):
                    project(normalized,target)
                results.append({"group":group,"index":i,"matched":True,"valid":True})
                if len(previews)<8 or group=="holdout":
                    previews.append({"group":group,"index":i,"normalized":mapped,"field_trace":trace})
            except (ValueError,TypeError,KeyError,MappingError,ValidationError,OverflowError):
                results.append({"group":group,"index":i,"matched":signature_matches(signature,payload),"valid":False,
                                "reason":"signature, typed fields, canonical schema or target projection rejected the sample"})
    near_miss=False
    for i,payload in enumerate(negatives):
        matched=signature_matches(signature,payload)
        try:
            f,fields=parse_structured(payload)
            if f==fmt and set(signature["required_fields"])<=set(fields) and fields.get(identity_key)!=signature["identity_value"]:
                near_miss=True
        except ValueError:
            pass
        results.append({"group":"negative","index":i,"matched":matched,"valid":not matched})
    for i,payload in enumerate(controls):
        matched=signature_matches(signature,payload)
        results.append({"group":"builtin_control","index":i,"matched":matched,"valid":not matched})
    groups={}
    for group in ("training","holdout","negative","builtin_control"):
        subset=[r for r in results if r["group"]==group]
        groups[group]={"passed":sum(r["valid"] for r in subset),"total":len(subset)}
    ready=near_miss and all(r["valid"] for r in results) and bool(controls)
    review={"detection":detection,"mapping_config":config,"results":results,"groups":groups,
            "near_miss_negative_present":near_miss,"previews":previews,"ready_for_review":ready,
            "auto_activated":False,"spec_fingerprint":fingerprint(spec),
            "scope":"Structural and projection validation for the supplied samples; not a statistical accuracy guarantee."}
    return review
