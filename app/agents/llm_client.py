"""Single chat call shared by the agents (Ollama or any OpenAI-compatible endpoint)."""
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Optional, Tuple
import httpx

from app.config import settings


_disabled: ContextVar[bool] = ContextVar("llm_disabled", default=False)


@contextmanager
def llm_disabled():
    """Rule engine only: used for demo seeding, stored intelligence and the scripted benchmark."""
    token = _disabled.set(True)
    try:
        yield
    finally:
        _disabled.reset(token)


def resolve_backend(use_local_model: bool = False) -> Optional[Tuple[str, bool]]:
    """Returns (base_url, is_local) or None. Sensitive cases never leave the machine."""
    if _disabled.get():
        return None
    if settings.local_llm_base_url and (use_local_model or not settings.llm_api_key):
        return settings.local_llm_base_url, True
    if settings.llm_api_key and not use_local_model:
        return settings.llm_base_url, False
    return None


def chat(prompt: str, base_url: str, is_local: bool, temperature: float = 0.3) -> str:
    body = {
        "model": settings.local_llm_model if is_local else settings.llm_model,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": temperature,
    }
    headers = {}
    if is_local:
        body["reasoning_effort"] = "none"  # thinking models otherwise spend the whole timeout reasoning
    else:
        headers["Authorization"] = f"Bearer {settings.llm_api_key}"
    resp = httpx.post(
        f"{base_url.rstrip('/')}/chat/completions",
        headers=headers,
        json=body,
        timeout=settings.llm_timeout_seconds,
    )
    resp.raise_for_status()
    return resp.json()["choices"][0]["message"]["content"]
