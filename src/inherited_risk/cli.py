"""Command line interface: ``python -m inherited_risk run``."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from datetime import datetime, timezone

from . import __version__, config
from .analyze import analyze
from .collect import collect
from .enrich import enrich
from .http_client import CachedClient, OfflineCacheMiss
from .report import headline, write_results
from .sample import load_sample, select_sample
from .sbom import compare_all

log = logging.getLogger("inherited_risk")


def _select(client: CachedClient, settings: config.Settings) -> None:
    sample = select_sample(client, settings.sampling)
    config.SAMPLE_FILE.parent.mkdir(parents=True, exist_ok=True)
    config.SAMPLE_FILE.write_text(json.dumps(sample, indent=2), encoding="utf-8")
    log.info("Wrote %d packages to %s", len(sample["packages"]), config.SAMPLE_FILE)


def _run(client: CachedClient, settings: config.Settings, resolver: str) -> None:
    if not config.SAMPLE_FILE.exists():
        log.info("No pinned sample found; selecting one first")
        _select(client, settings)
    sample_info = json.loads(config.SAMPLE_FILE.read_text(encoding="utf-8"))
    sample = load_sample()

    graphs, repos = collect(client, sample, resolver)
    dataset = enrich(client, graphs, repos)
    analysis = analyze(dataset, settings.thresholds, settings.maintenance)

    window = client.collection_window()
    metadata = {
        "tool_version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "data_collected_from": window[0],
        "data_collected_to": window[1],
        "sample_rule": sample_info["rule"],
        "sample_selected_at": sample_info.get("selected_at"),
        "sample_size": len(sample),
        "resolver_mode": resolver,
        "network_calls": client.network_calls,
        "cache_hits": client.cache_hits,
    }
    write_results(analysis, config.RESULTS_DIR, metadata)
    print(headline(analysis))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m inherited_risk",
        description="Measure supply chain risk that PyPI packages inherit from dependencies.",
    )
    parser.add_argument("command", choices=["run", "select-sample", "compare-sboms"],
                        help="'run' executes collect -> enrich -> analyze -> report;"
                             " 'select-sample' (re)builds data/sample.json;"
                             " 'compare-sboms' compares data/sboms/ with deps.dev graphs")
    parser.add_argument("--offline", action="store_true",
                        help="use only cached responses; fail if one is missing")
    parser.add_argument("--resolver", choices=["auto", "deps.dev", "syft"], default="auto",
                        help="where dependency graphs come from: 'auto' uses deps.dev and"
                             " falls back to a Syft-scanned install when deps.dev has no"
                             " graph; 'syft' resolves every package by installing it;"
                             " 'deps.dev' never installs anything (default: auto)")
    parser.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    settings = config.Settings(offline=args.offline)
    client = CachedClient(offline=settings.offline)

    if args.command == "compare-sboms":
        for row in compare_all():
            print(f"{row['package']}: {row['same_name_and_version']}/{row['dependencies_compared']}"
                  f" exact, {row['same_name']}/{row['dependencies_compared']} by name;"
                  f" only in SBOM {row['only_in_sbom']}, only in deps.dev"
                  f" {row['only_in_depsdev']}, version differs {row['version_differs']}")
        return 0

    try:
        if args.command == "select-sample":
            _select(client, settings)
        else:
            _run(client, settings, args.resolver)
    except OfflineCacheMiss as exc:
        log.error("%s. Run once without --offline to populate the cache.", exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
