"""Knowledge ingestion CLI. Offline: it reads only the files named in the manifest (after checking their SHA-256).

    python -m app.rag.ingest verify                    # check the manifest and every file's hash; no database
    python -m app.rag.ingest ingest                    # parse, chunk, embed and store (needs AEGIS_POSTGRES_URL)
    python -m app.rag.ingest search "spf softfail"     # print the nearest passages, to inspect or calibrate
    python -m app.rag.ingest attack-subset BUNDLE OUT T1566 T1598 ...   # re-derive the ATT&CK corpus file

`ingest` is idempotent: a document whose hash and embedder are unchanged is skipped. The first `ingest` or `search`
downloads the embedding model (about 67 MB) unless it is already cached. Output never includes passage text from
user data; there is none here.
"""

import argparse
import sys
from pathlib import Path

import psycopg

from app.rag import store
from app.rag.chunk import chunk_sections, embedding_text
from app.rag.embed import Embedder, FastEmbedder
from app.rag.manifest import (
    DEFAULT_MANIFEST,
    ManifestError,
    load_manifest,
    read_verified,
)
from app.rag.parse import attack_subset, parse
from app.rag.retrieve import DEFAULT_MIN_SCORE, retrieve

BATCH = 32


def prepare(manifest_path: Path):
    """Yield (source, chunks) for every document, each file verified against its hash first."""
    manifest = load_manifest(manifest_path)
    for source in manifest.documents:
        data = read_verified(source, manifest_path.parent)
        chunks = chunk_sections(parse(source.format, data))
        if not chunks:
            raise ManifestError(f"{source.id}: no usable text was found")
        yield source, chunks


def ingest(conn: psycopg.Connection, manifest_path: Path, embedder: Embedder) -> list[str]:
    """Store every document that is new or changed. Returns one summary line per document."""
    lines = []
    for source, chunks in prepare(manifest_path):
        if store.up_to_date(conn, source, embedder.name, len(chunks)):
            lines.append(f"{source.id}: unchanged ({len(chunks)} chunks)")
            continue
        texts = [embedding_text(source.title, c) for c in chunks]
        vectors = [v for i in range(0, len(texts), BATCH) for v in embedder.embed_passages(texts[i : i + BATCH])]
        with conn.transaction():
            store.replace_document(conn, source, chunks, vectors, embedder.name)
        lines.append(f"{source.id}: stored {len(chunks)} chunks")
    return lines


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m app.rag.ingest")
    p.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("verify")
    sub.add_parser("ingest")
    s = sub.add_parser("search")
    s.add_argument("query")
    s.add_argument("-k", type=int, default=5)
    s.add_argument("--min-score", type=float, default=DEFAULT_MIN_SCORE)
    a = sub.add_parser("attack-subset")
    a.add_argument("bundle", type=Path)
    a.add_argument("out", type=Path)
    a.add_argument("ids", nargs="+")
    args = p.parse_args(argv)

    try:
        if args.cmd == "verify":
            for source, chunks in prepare(args.manifest):
                print(f"{source.id}: ok, {len(chunks)} chunks, sha256 {source.sha256[:12]}")
            return 0
        if args.cmd == "attack-subset":
            args.out.write_bytes(attack_subset(args.bundle.read_bytes(), set(args.ids)))
            return 0

        from app.config import Settings

        url = Settings().postgres_url.get_secret_value()
        if not url:
            print("AEGIS_POSTGRES_URL is not set", file=sys.stderr)
            return 2
        embedder = FastEmbedder()
        with psycopg.connect(url) as conn:
            if args.cmd == "ingest":
                print("\n".join(ingest(conn, args.manifest, embedder)))
            else:
                for h in retrieve(conn, embedder, args.query, k=args.k, min_score=args.min_score):
                    print(f"{h.score:.3f}  {h.doc_id}#{h.section[:50]}  {h.url}\n       {h.text[:160]}")
        return 0
    except (ManifestError, ValueError, store.EmbedderMismatch) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except Exception as e:  # noqa: BLE001 - driver messages can contain the connection string
        print(f"failed: {type(e).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
