"""Limite de requisições em memória (janela deslizante por chave).

Protege os endpoints dos agentes e o login contra abuso. É por processo:
com vários workers, o limite efetivo é multiplicado pelo número de workers
(o docker-compose usa um só). Para vários servidores, colocar um proxy com
limite próprio na frente.
"""
from __future__ import annotations

import threading
import time
from collections import deque


class RateLimiter:
    def __init__(self, max_keys: int = 50000):
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()
        self._max_keys = max_keys

    def hit(self, key: str, limit: int, window: float = 60.0) -> float:
        """Registra uma requisição. Devolve 0 se permitida, ou segundos até liberar."""
        now = time.monotonic()
        with self._lock:
            q = self._hits.get(key)
            if q is None:
                if len(self._hits) >= self._max_keys:
                    self._gc(now, window)
                q = self._hits[key] = deque()
            while q and q[0] <= now - window:
                q.popleft()
            if len(q) >= limit:
                return max(0.1, q[0] + window - now)
            q.append(now)
            return 0.0

    def _gc(self, now: float, window: float) -> None:
        for k in [k for k, q in self._hits.items() if not q or q[-1] <= now - window]:
            del self._hits[k]
        if len(self._hits) >= self._max_keys:  # ainda cheio: descarta tudo (prefere disponibilidade)
            self._hits.clear()
