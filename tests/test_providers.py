import httpx
import pytest

from backend.config import Settings
from backend.llm import ModelError, NoModelConfigured, select_completer


@pytest.mark.parametrize("provider,host,limit", [
    ("openrouter", "https://openrouter.ai/api/v1", "max_tokens"),
    ("groq", "https://api.groq.com/openai/v1", "max_completion_tokens"),
    ("ollama", "http://localhost:11434", None),
])
def test_provider(monkeypatch, provider, host, limit):
    settings = Settings(_env_file=None, llm_provider=provider, ollama_model="local",
                        groq_api_key="groq", openrouter_api_key="openrouter")
    model = getattr(settings, f"{provider}_model")

    def post(url, *, headers, json, timeout):
        assert json["model"] == model
        assert [m["content"] for m in json["messages"]] == ["system", "user"]
        if not limit:
            assert headers == {} and url == host + "/api/chat"
            return httpx.Response(200, json={"message": {"content": "{}"}})
        assert url == host + "/chat/completions"
        assert headers == {"Authorization": f"Bearer {provider}"}
        assert json[limit] == settings.max_reply_tokens
        assert json["response_format"]["type"] == "json_object"
        return httpx.Response(200, json={"choices": [
            {"finish_reason": "stop", "message": {"content": "{}"}}
        ]})

    monkeypatch.setattr(httpx, "post", post)
    complete, label = select_completer(settings)
    assert label == (f"{provider}/{model}" if limit else model)
    assert complete("system", "user") == "{}"


@pytest.mark.parametrize("provider", ["groq", "openrouter"])
def test_no_key(provider):
    with pytest.raises(NoModelConfigured, match="API_KEY"):
        select_completer(Settings(_env_file=None, llm_provider=provider))


@pytest.mark.parametrize("status,body,reason", [
    (401, {}, "denied"),
    (404, {}, "endpoint"),
    (429, {}, "quota"),
    (503, {}, "503"),
    (200, {"choices": []}, "invalid"),
    (200, {"choices": [{"finish_reason": "length"}]}, "cut off"),
    (200, {"choices": [{"finish_reason": "stop", "message": {"content": None}}]}, "empty"),
])
def test_provider_failure(monkeypatch, status, body, reason):
    complete, _ = select_completer(Settings(_env_file=None, llm_provider="groq", groq_api_key="secret"))
    body["error"] = "sensitive upstream data"
    monkeypatch.setattr(httpx, "post", lambda *a, **kw: httpx.Response(status, json=body))
    with pytest.raises(ModelError, match=reason) as error:
        complete("system", "user")
    assert "sensitive" not in str(error.value)


def test_measurements_do_not_include_prompts_or_credentials(monkeypatch):
    from backend.guardrail.experiment import measure, summary
    settings = Settings(_env_file=None, llm_provider="openrouter", openrouter_api_key="private")
    complete, _ = select_completer(settings)
    body = {"usage": {"prompt_tokens": 32, "completion_tokens": 9}, "model": "test",
            "choices": [{"finish_reason": "stop", "message": {"content": "bad json"}}]}
    monkeypatch.setattr(httpx, "post", lambda *a, **kw: httpx.Response(200, json=body))
    record = measure(complete, "private", "private")
    assert record.pop("text") == "bad json"
    assert record["outcome"] == "malformed"
    body["choices"][0]["finish_reason"] = "length"
    cut = measure(complete, "private", "private")
    assert cut["outcome"] == "truncated"
    stats = summary([record, cut])
    assert stats["input_tokens"] == 64 and stats["output_tokens"] == 18
    assert "private" not in str(stats)
