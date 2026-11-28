"""Embedding models. An embedder turns text into fixed-size unit vectors; vectors from different embedders are
not comparable, so each stored chunk records the embedder's `name` and retrieval refuses to mix them."""

import math
from typing import Protocol

DIM = 384  # the knowledge_chunks.embedding column width


class Embedder(Protocol):
    name: str

    def embed_passages(self, texts: list[str]) -> list[list[float]]: ...

    def embed_query(self, text: str) -> list[float]: ...


class FastEmbedder:
    """BAAI/bge-small-en-v1.5 (MIT, 384 dimensions) through fastembed + onnxruntime: local, no API key, no network at
    query time. fastembed serves the quantized ONNX build `Qdrant/bge-small-en-v1.5-onnx-Q`; the first use downloads
    it (about 67 MB) from Hugging Face into fastembed's cache (override with FASTEMBED_CACHE_PATH)."""

    MODEL = "BAAI/bge-small-en-v1.5"
    name = f"fastembed:{MODEL}"

    def __init__(self) -> None:
        self._model = None

    def _load(self):
        if self._model is None:
            from fastembed import (
                TextEmbedding,  # imported lazily: the app and its tests do not need it
            )

            self._model = TextEmbedding(self.MODEL)
        return self._model

    def embed_passages(self, texts: list[str]) -> list[list[float]]:
        return [[float(x) for x in v] for v in self._load().passage_embed(texts)]

    def embed_query(self, text: str) -> list[float]:
        return [float(x) for x in next(iter(self._load().query_embed(text)))]


def to_vector_literal(vec: list[float]) -> str:
    """pgvector text form '[0.1,0.2,...]'. Validates width and finiteness so a bad embedder fails loudly here."""
    if len(vec) != DIM or not all(math.isfinite(x) for x in vec):
        raise ValueError(f"embedding must be {DIM} finite numbers")
    return "[" + ",".join(f"{x:.8g}" for x in vec) + "]"
