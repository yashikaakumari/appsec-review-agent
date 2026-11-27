"""Retrieval over local security notes using TF-IDF vectors and cosine similarity."""
import math
import re
from collections import Counter
from pathlib import Path

KNOWLEDGE_DIR = Path(__file__).resolve().parent.parent / "knowledge"


def tokenize(text):
    return re.findall(r"[a-z0-9]+", text.lower())


class KnowledgeBase:
    def __init__(self, folder=KNOWLEDGE_DIR):
        self.documents = {}
        for file in sorted(Path(folder).glob("*.md")):
            self.documents[file.stem] = file.read_text(encoding="utf-8")
        if not self.documents:
            raise ValueError(f"No notes found in {folder}")

        counts = {name: Counter(tokenize(text)) for name, text in self.documents.items()}
        document_frequency = Counter()
        for words in counts.values():
            document_frequency.update(words.keys())

        total = len(counts)
        self.idf = {word: math.log((1 + total) / (1 + df)) + 1 for word, df in document_frequency.items()}
        self.vectors = {name: self._vector(words) for name, words in counts.items()}

    def _vector(self, counts):
        vector = {word: count * self.idf[word] for word, count in counts.items() if word in self.idf}
        length = math.sqrt(sum(value * value for value in vector.values()))
        if length == 0:
            return {}
        return {word: value / length for word, value in vector.items()}

    def search(self, query, top_k=1):
        """Return up to top_k (name, text, score) results, best first."""
        query_vector = self._vector(Counter(tokenize(query)))
        results = []
        for name, vector in self.vectors.items():
            score = sum(value * vector.get(word, 0) for word, value in query_vector.items())
            if score > 0:
                results.append((name, self.documents[name], score))
        results.sort(key=lambda result: result[2], reverse=True)
        return results[:top_k]
