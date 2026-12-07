"""Replay installed inventory against a frozen NVD SQLite snapshot, offline.

Run this same script with PYTHONPATH pointing at each source revision. Missing
pages are provider gaps, never empty responses. Outputs are private when the
input is private. No endpoint data or credentials are sent to any provider.
"""
import argparse
from dataclasses import asdict
from datetime import datetime
import hashlib
import json
from pathlib import Path
import sqlite3
import time

from csa_console.collector_package import COLLECTOR_VERSION
from cve.cache import NvdCache
from cve.client import NvdClient
from cve.exceptions import NvdRequestError
from cve.service import CveService, _product_key
from software.inventory import build_inventory


REPLAY_SCHEMA = 2


class FrozenNvd:
    def __init__(self, path, as_of, supplement=None):
        self.db = sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)
        self.as_of = as_of
        self.misses = set()
        self.sources = set()
        self.supplement = supplement

    def get(self, key):
        row = self.db.execute(
            'SELECT response_json, created_at, expires_at FROM nvd_cache WHERE cache_key=?',
            (key,),
        ).fetchone()
        if row and datetime.fromisoformat(row[1]) <= self.as_of < datetime.fromisoformat(row[2]):
            self.sources.add((key, row[1], hashlib.sha256(row[0].encode()).hexdigest()))
            return json.loads(row[0])
        return self.supplement.get(key) if self.supplement else None

    def get_cpe_catalog_record(self, identity):
        row = self.db.execute(
            'SELECT products_json, created_at, expires_at FROM cpe_catalog_v2 WHERE identity=?',
            (identity,),
        ).fetchone()
        if row and datetime.fromisoformat(row[1]) <= self.as_of < datetime.fromisoformat(row[2]):
            products = json.loads(row[0])
            self.sources.add((identity, row[1], hashlib.sha256(row[0].encode()).hexdigest()))
            return dict(products=products, state='FRESH', source='NVD_CPE_API',
                        sourceVersion='2.0', createdAt=row[1], expiresAt=row[2], negative=not products)
        return None


class OfflineClient(NvdClient):
    def _get_json(self, endpoint, params):
        key = NvdCache.make_key(endpoint, params)
        data = self.cache.get(key)
        if data is None:
            label = endpoint.split('/')[-2].upper()
            self.cache.misses.add((label, json.dumps(params, sort_keys=True)))
            raise NvdRequestError('Page absent from frozen snapshot', endpoint_label=label)
        label = 'cpe' if '/cpes/' in endpoint else 'cve'
        self.metrics[label + 'CacheHits'] += 1
        return data


def observation_key(software):
    """Match evidence across source revisions without using normalized identity."""
    identity = [
        software.vendor.casefold(), software.product.casefold(), software.version,
        software.normalization_trace.get("rawArchitecture", software.architecture),
        software.scope, software.source, software.uninstall_key, software.install_location,
        software.install_date.isoformat() if software.install_date else None,
    ]
    return hashlib.sha256(json.dumps(identity, ensure_ascii=False).encode("utf-8")).hexdigest()


def describe_observations(products, evaluations):
    """Attach the historical evaluation only to its originating installation."""
    observations = []
    attributed = set()
    for software in products:
        key = _product_key(software)
        row = evaluations[key]
        initial = key not in attributed
        observations.append(dict(
            observationKey=observation_key(software),
            identity=[software.vendor, software.product, software.version,
                      software.normalization_trace.get("rawArchitecture", software.architecture), software.scope],
            canonicalFamily=[software.normalized_vendor.casefold(), software.normalized_product.casefold()],
            productKey=key if initial else None,
            legacyCoalescedInto=None if initial else key,
            observedCount=getattr(software, "observation_count", 1),
            architecture=software.architecture,
            state=row.terminal_status if initial else "NOT_EVALUATED",
            reason=row.terminal_reason_code if initial else "LEGACY_IDENTITY_COLLISION",
            eligible=initial and row.eligibility_status == "ELIGIBLE",
            mapped=initial and row.product_mapping_status == "SUCCESS",
            componentScope=getattr(software, "component_scope", {}),
            source=(row.discovery_trace.get("mappingEvidence") or row.mapping_source) if initial else None,
            rationale=(row.failure_reason or row.provider_reason or row.terminal_reason_code)
                if initial else "Historical scan did not independently evaluate this installation.",
            evaluationScope=dict(cpe=row.cpe, queryMode=row.discovery_trace.get("providerQueryMode"),
                                 providerStatus=row.provider_query_status, rowsReceived=row.records_received)
                if initial else {},
            versionEvidence=software.normalization_trace.get("version", {}),
        ))
        attributed.add(key)
    return observations


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('evidence', 'cache', 'output'):
        parser.add_argument('--' + arg, type=Path, required=True)
    parser.add_argument('--as-of', type=datetime.fromisoformat, required=True)
    parser.add_argument('--supplement', type=Path)
    parser.add_argument('--supplement-as-of', type=datetime.fromisoformat)
    parser.add_argument('--discovery-dir', type=Path, help='Add pinned independent product indexes explicitly')
    parser.add_argument('--discovery-as-of', type=datetime.fromisoformat)
    parser.add_argument('--compare', type=Path, help='Earlier replay on the same input/snapshots')
    args = parser.parse_args()
    raw_bytes = args.evidence.read_bytes()
    raw = json.loads(raw_bytes)
    if bool(args.supplement) != bool(args.supplement_as_of):
        parser.error('Supply both --supplement and --supplement-as-of')
    if bool(args.discovery_dir) != bool(args.discovery_as_of):
        parser.error('Supply both --discovery-dir and --discovery-as-of')
    supplement = FrozenNvd(args.supplement, args.supplement_as_of) if args.supplement else None
    cache = FrozenNvd(args.cache, args.as_of, supplement)
    client = OfflineClient(cache=cache, api_key='synthetic-replay-mode-no-network')
    if args.discovery_dir:
        from cve.discovery import ProductDiscovery
        discovery = ProductDiscovery(args.discovery_dir, now=args.discovery_as_of)
        if not discovery.revisions:
            parser.error('No independent source indexes available for the replay')
        service = CveService(client=client, discovery=discovery)
    else:
        service = CveService(client=client)
    runs = []
    try:
        for label in ('cold resolver', 'warm resolver'):
            start = time.perf_counter()
            inventory = build_inventory(raw['software']['items'],
                                        unknown_products_path=args.output.with_suffix('.unknown.log'))
            summary = service.scan_inventory(inventory, raw)
            runs.append(dict(mode=label, seconds=round(time.perf_counter()-start, 3),
                             completed=summary.evaluated_products, eligible=summary.eligible_products))
        confirmed = sorted({(_product_key(row.software), row.cve.cve_id)
                            for row in summary.assessments if row.applicability.value == 'AFFECTED'})
        evaluations = {item.product_key: item for item in summary.product_evaluations}
        observations = describe_observations(inventory.products, evaluations)
        output = dict(inputSha256=hashlib.sha256(raw_bytes).hexdigest(),
            replaySchemaVersion=REPLAY_SCHEMA,
            engineVersion=COLLECTOR_VERSION,
            snapshotAsOf=args.as_of.isoformat(), rawObservations=len(raw['software']['items']),
            supplementAsOf=args.supplement_as_of.isoformat() if supplement else None,
            productRows=inventory.product_count, eligible=summary.eligible_products,
            mapped=summary.products_with_cpe, completed=summary.evaluated_products,
            confirmedUniqueCves=len({cve for _, cve in confirmed}),
            confirmedRelationships=len(confirmed),
            confirmed=confirmed, sources=sorted(cache.sources), missingPages=sorted(cache.misses),
            supplementalSources=sorted(supplement.sources) if supplement else [],
            observations=observations,
            rows=[asdict(item) for item in summary.product_evaluations],
            telemetry=summary.telemetry, runs=runs)
        nvd_lookups = [item for item in summary.product_evaluations
                       if item.eligibility_status == "ELIGIBLE" and item.provider_query_status == "SUCCESS"
                       and not item.discovery_trace.get("nvdMalformedRows")]
        output["nvdCompletedLookups"] = len(nvd_lookups)
        if args.discovery_dir:
            from analysis_context import AnalysisContext
            from analyzer import _cve_analysis_metadata
            metadata = _cve_analysis_metadata(AnalysisContext(raw, inventory, cve_summary=summary))
            output["productDiscoveryCoverage"] = metadata["productDiscoveryCoverage"]
            output["discoveryAsOf"] = args.discovery_as_of.isoformat()
            output["sourceActions"] = sorted(
                (entry["provider"], row.cve.cve_id, _product_key(row.software), row.applicability.value)
                for row in summary.assessments for entry in row.discovery_evidence
                if row.applicability.value in {"AFFECTED", "POSSIBLY_AFFECTED"}
                and entry["state"] in {"AFFECTED", "POSSIBLY_AFFECTED"}
            )
        args.output.write_text(json.dumps(output, indent=2, ensure_ascii=False), encoding='utf-8')
        if args.compare:
            baseline = json.loads(args.compare.read_bytes())
            delta = compare(baseline, output)
            args.output.with_suffix('.delta.json').write_text(json.dumps(delta, indent=2, ensure_ascii=False), encoding='utf-8')
        print(json.dumps({key: output[key] for key in ('rawObservations', 'productRows', 'eligible', 'mapped', 'completed',
                         'confirmedRelationships', 'confirmedUniqueCves', 'nvdCompletedLookups', 'runs')} |
                         {'missingPages': len(cache.misses)}))
    finally:
        client.session.close()
        cache.db.close()
        if supplement:
            supplement.db.close()


def compare(baseline, current):
    """Keep the original eligible scope and show new/split observations separately."""
    if any(run.get('replaySchemaVersion') != REPLAY_SCHEMA for run in (baseline, current)):
        raise ValueError('Replay both source revisions with the current replay script')
    for field in ('inputSha256', 'snapshotAsOf', 'supplementAsOf'):
        if baseline[field] != current[field]:
            raise ValueError(f'Cannot compare different frozen inputs: {field}')
    from software.scope import coverage_bridge

    def index(output):
        rows = output['observations']
        indexed = {row['observationKey']: row for row in rows}
        if len(indexed) != len(rows):
            raise ValueError('Replay source returned ambiguous observation identities')
        return indexed

    def result_fields(row):
        return {name: value for name, value in row.items() if name != 'productKey'} if row else None

    before = index(baseline)
    after = index(current)
    old_matches = {}
    new_matches = {}
    for output, target in ((baseline, old_matches), (current, new_matches)):
        for key, cve in output['confirmed']:
            target.setdefault(key, set()).add(cve)
    rows = []
    relationships_added = relationships_removed = legacy_projected = 0
    for key in sorted(before.keys() | after.keys()):
        previous, revised = before.get(key), after.get(key)
        old_ids = old_matches.get(previous['productKey'], set()) if previous else set()
        new_ids = new_matches.get(revised['productKey'], set()) if revised else set()
        relationships_added += len(new_ids - old_ids)
        relationships_removed += len(old_ids - new_ids)
        if previous:
            legacy_projected += len(old_matches.get(previous.get('legacyCoalescedInto'), ()))
        if result_fields(previous) != result_fields(revised) or old_ids != new_ids:
            rows.append(dict(observationKey=key, before=previous, after=revised,
                             confirmedAdded=sorted(new_ids-old_ids), confirmedRemoved=sorted(old_ids-new_ids)))

    def bridge(rows, component_policy):
        return coverage_bridge([{'softwareResults': [
            dict(componentScope=component_policy.get(row['observationKey'], row)['componentScope'],
                 observationCount=row['observedCount'],
                 cvePipeline=dict(terminalStatus=row['state'],
                                  productMappingStatus='SUCCESS' if row.get('mapped') else 'NOT_EVALUATED',
                                  eligibilityStatus='ELIGIBLE' if row['eligible'] else 'NOT_ELIGIBLE'))
            for row in rows
        ]}])
    denominator = [key for key, row in before.items() if row['eligible']]
    completed = sum(after.get(key, {}).get('state') == 'COMPLETED' for key in denominator)
    # Apply the same independently assessable physical roster to both versions.
    # Rows missed by legacy coalescing enter the denominator as gaps.
    comparable_before = [
        {**row, **{field: before[key][field] if key in before else fallback
                   for field, fallback in (('state', 'NOT_EVALUATED'), ('eligible', False), ('mapped', False))}}
        for key, row in after.items()
    ]
    return dict(inputSha256=current['inputSha256'], frozenEligible=dict(
        total=len(denominator), before=sum(before[key]['state'] == 'COMPLETED' for key in denominator), after=completed),
        beforeBridge=bridge(baseline['observations'], before),
        comparableBeforeB=bridge(comparable_before, after)['kpiB'],
        afterBridge=bridge(current['observations'], after),
        confirmedRelationshipsAdded=relationships_added,
        confirmedRelationshipsRemoved=relationships_removed,
        legacyProjectedRelationshipCount=legacy_projected,
        confirmedIdsAdded=sorted({v for _, v in current['confirmed']}-{v for _, v in baseline['confirmed']}),
        confirmedIdsRemoved=sorted({v for _, v in baseline['confirmed']}-{v for _, v in current['confirmed']}),
        rows=rows)


if __name__ == '__main__':
    main()
