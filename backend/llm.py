"""The model call. Everything else treats a model as a `Completer`: a function
from (system prompt, user prompt) to the reply text."""
from __future__ import annotations

import logging
from contextvars import ContextVar
from typing import Callable

import httpx

from backend.config import Settings

Completer = Callable[[str, str], str]

log = logging.getLogger("warrant.llm")


class ModelError(Exception):
    """The model could not be reached or gave no usable reply. The message is
    safe to store and show."""


class TruncatedReply(ModelError):
    def __init__(self):
        super().__init__("the model's reply was cut off before it finished")


response_metadata: ContextVar[dict | None] = ContextVar("response_metadata", default=None)


def _body(response, provider):
    try:
        body = response.json()
    except ValueError as exc:
        raise ModelError(f"{provider} returned an invalid response") from exc
    if not isinstance(body, dict):
        raise ModelError(f"{provider} returned an invalid response")
    metadata = response_metadata.get()
    if metadata is not None:
        usage = body.get("usage")
        if not isinstance(usage, dict):
            usage = {}
        for name, value in (("input_tokens", usage.get("prompt_tokens", body.get("prompt_eval_count"))),
                            ("output_tokens", usage.get("completion_tokens", body.get("eval_count")))):
            if type(value) is int and value >= 0:
                metadata[name] = value
        metadata["http_status"] = response.status_code
        if isinstance(body.get("model"), str):
            metadata["model"] = body["model"][:160]
    return body


class NoModelConfigured(Exception):
    pass


def _headers(settings: Settings) -> dict[str, str]:
    if not settings.ollama_api_key:
        return {}
    return {"Authorization": f"Bearer {settings.ollama_api_key}"}


def ollama_completer(settings: Settings, *, observe=None) -> Completer:
    if not settings.ollama_model:
        raise NoModelConfigured()
    url = settings.ollama_base_url.rstrip("/") + "/api/chat"

    def complete(system: str, user: str) -> str:
        try:
            response = httpx.post(
                url,
                json={
                    "model": settings.ollama_model,
                    "messages": [
                        {"role": "system", "content": system},
                        {"role": "user", "content": user},
                    ],
                    "stream": False,
                    "format": "json",
                    # Thinking is slow and, with format=json, can use up the
                    # reply's tokens before the answer starts.
                    "think": False,
                    "options": {
                        "num_predict": settings.max_reply_tokens,
                        "num_ctx": settings.ollama_num_ctx,
                    },
                },
                headers=_headers(settings),
                timeout=settings.ollama_timeout_seconds,
            )
        except httpx.ConnectError as exc:
            raise ModelError("could not reach Ollama - is it running?") from exc
        except httpx.TimeoutException as exc:
            raise ModelError("the model timed out") from exc
        except httpx.HTTPError as exc:
            raise ModelError("could not reach Ollama") from exc
        if observe:
            observe(response)
        if response.status_code in (401, 403):
            raise ModelError("Ollama rejected the API key")
        if response.status_code == 404:
            raise ModelError(f"Ollama model {settings.ollama_model} is not available")
        if response.status_code != 200:
            raise ModelError(f"Ollama returned HTTP {response.status_code}")
        body = _body(response, "Ollama")
        if body.get("done_reason") == "length":
            raise TruncatedReply()
        message = body.get("message")
        if not isinstance(message, dict) or not isinstance(message.get("content"), str):
            raise ModelError("Ollama returned an invalid response")
        if body.get("done") is False or not message["content"].strip():
            raise ModelError("Ollama returned an empty or incomplete reply")
        return message["content"]

    return complete


def ollama_unavailable(settings: Settings) -> str | None:
    """Why the configured model cannot be used right now, or None if it can.
    Checked once before a long evaluation."""
    try:
        response = httpx.get(
            settings.ollama_base_url.rstrip("/") + "/api/tags",
            headers=_headers(settings), timeout=10.0,
        )
    except httpx.HTTPError:
        return f"could not reach Ollama at {settings.ollama_base_url} - is it running?"
    if response.status_code in (401, 403):
        return "Ollama rejected the API key"
    if response.status_code != 200:
        return f"Ollama returned HTTP {response.status_code}"
    names = {m.get("name") for m in response.json().get("models", [])}
    wanted = settings.ollama_model
    if wanted not in names and f"{wanted}:latest" not in names:
        return f"Ollama model {wanted} is not available at {settings.ollama_base_url}"
    return None


def select_completer(settings: Settings, *, observe=None) -> tuple[Completer, str]:
    """Pin the provider and model for the entire run, including repairs."""
    provider = settings.llm_provider
    if provider == "ollama":
        return ollama_completer(settings, observe=observe), settings.ollama_model or ""
    if provider == "groq":
        url = "https://api.groq.com/openai/v1/chat/completions"
        model, key = settings.groq_model, settings.groq_api_key
        limit = "max_completion_tokens"
    else:
        url = "https://openrouter.ai/api/v1/chat/completions"
        model, key = settings.openrouter_model, settings.openrouter_api_key
        limit = "max_tokens"
    model = model.strip()
    key = key.strip()
    if not model or not key:
        raise NoModelConfigured(
            f"Set WARRANT_{provider.upper()}_MODEL and WARRANT_{provider.upper()}_API_KEY."
        )

    def complete(system: str, user: str) -> str:
        try:
            response = httpx.post(
                url,
                headers={"Authorization": f"Bearer {key}"},
                json={
                    "model": model,
                    "messages": [
                        {"role": "system", "content": system},
                        {"role": "user", "content": user},
                    ],
                    "response_format": {"type": "json_object"},
                    limit: settings.max_reply_tokens,
                    "stream": False,
                },
                timeout=settings.llm_timeout_seconds,
            )
        except httpx.TimeoutException as exc:
            raise ModelError(f"{provider} timed out") from exc
        except httpx.HTTPError as exc:
            raise ModelError(f"could not reach {provider}") from exc
        if observe:
            observe(response)
        if response.status_code in (401, 403):
            raise ModelError(f"{provider} denied access. Check the API key and model permissions.")
        if response.status_code == 404:
            raise ModelError(f"{provider} found no matching endpoint (HTTP 404). Check model availability and routing settings.")
        if response.status_code == 429:
            raise ModelError(f"{provider} rate limit or quota reached")
        if response.status_code != 200:
            raise ModelError(f"{provider} returned HTTP {response.status_code}")
        try:
            choice = _body(response, provider)["choices"][0]
            if not isinstance(choice, dict):
                raise TypeError
            if choice.get("finish_reason") == "length":
                raise TruncatedReply()
            if choice.get("finish_reason") != "stop":
                raise ModelError(f"{provider} did not complete the reply")
            content = choice["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError, AttributeError) as exc:
            raise ModelError(f"{provider} returned an invalid response") from exc
        if not isinstance(content, str) or not content.strip():
            raise ModelError(f"{provider} returned an empty reply")
        return content

    return complete, f"{provider}/{model}"
