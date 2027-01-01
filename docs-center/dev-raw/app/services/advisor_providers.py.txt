"""AI Advisor provider clients.

Built on ``httpx`` alone — already a dependency — instead of the official
``openai``/``anthropic`` SDKs. Those would be new pip packages that every
offline installer bundle (debian/rhel/suse) has to carry for a REST call this
small; same reasoning that keeps the operator CLI and the update-package
verifier stdlib-only. ``openai`` kind also covers any OpenAI-COMPATIBLE
gateway (Azure OpenAI behind a proxy, LiteLLM, vLLM with an API-key front
door) by pointing ``base_url`` at it — that is the "custom endpoint,
non-personal credential" case from the design discussion, not a second code
path.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx

DEFAULT_TIMEOUT = 180.0  # a cold 32B model load on the shared Ollama host measured ~101s end-to-end
#: Opening the connection is not the model thinking: a host that is gone
#: (powered off, no route, a firewall that drops) must fail in seconds so the
#: exchange can move to the next provider, not after the 180 s read budget.
CONNECT_TIMEOUT = 10.0
KINDS = ("ollama", "openai", "anthropic")


@dataclass
class ChatResult:
    """``prompt_tokens``/``completion_tokens`` are ``None`` when the provider
    did NOT report usage -- which is not the same statement as zero. Several
    OpenAI-compatible gateways omit the ``usage`` block entirely; coercing that
    to 0 would publish a token count the product never measured."""
    text: str
    raw: dict = field(default_factory=dict)
    prompt_tokens: int | None = None
    completion_tokens: int | None = None


def _timeout(total: float) -> httpx.Timeout:
    return httpx.Timeout(total, connect=min(total, CONNECT_TIMEOUT))


class ProviderError(RuntimeError):
    """A provider call failed. The message is safe to show the operator —
    never includes the API key (httpx exceptions do not echo headers back).
    ``status`` is the provider's HTTP status when it answered one (a 401 is
    how a provider signed in through a connection asks for a new login)."""

    def __init__(self, message: str = "", status: int | None = None):
        super().__init__(message)
        self.status = status


def unreachable(exc: BaseException) -> bool:
    """The provider was never reached: the connection could not be opened
    (no route, refused, DNS, connect timeout). Only then has nothing been
    sent, so asking another provider repeats no work and doubles no wait. A
    read timeout, an HTTP status or a broken stream is NOT this: the model
    got the question."""
    seen = 0
    while exc is not None and seen < 8:
        if isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout)):
            return True
        exc = exc.__cause__ or exc.__context__
        seen += 1
    return False


def _status_of(exc) -> int | None:
    resp = getattr(exc, "response", None) if isinstance(exc, httpx.HTTPStatusError) else None
    return resp.status_code if resp is not None else None



def _verify():
    """The trust store: a model endpoint behind the company CA verifies."""
    from . import trust_store
    return trust_store.verify_param()


def _net(url: str) -> dict:
    """TLS trust and the outbound proxy (Settings) for one call to ``url``."""
    from . import outbound_proxy
    return {"verify": _verify(), **outbound_proxy.call_kwargs(url)}


def chat_ollama(base_url: str, model: str, system: str, messages: list[dict],
                 *, timeout: float = DEFAULT_TIMEOUT) -> ChatResult:
    url = base_url.rstrip("/") + "/api/chat"
    payload = []
    if system:
        payload.append({"role": "system", "content": system})
    payload.extend(messages)
    try:
        r = httpx.post(url, json={"model": model, "messages": payload, "stream": False},
                        timeout=_timeout(timeout), **_net(url))
        _raise_for_status(r, f"Ollama at {url}")
        r.raise_for_status()
    except httpx.HTTPError as exc:
        raise ProviderError(f"Ollama request failed: {exc}", status=_status_of(exc)) from exc
    data = r.json()
    text = (data.get("message") or {}).get("content", "")
    return ChatResult(text=text, raw=data,
                       prompt_tokens=data.get("prompt_eval_count"),
                       completion_tokens=data.get("eval_count"))


def _chat_url(base_url: str) -> str:
    """Gateways list the full endpoint URL: accept it as the base URL too."""
    return base_url.rstrip("/").removesuffix("/chat/completions") + "/chat/completions"


def chat_openai_compatible(base_url: str, api_key: str, model: str, system: str,
                            messages: list[dict], *, timeout: float = DEFAULT_TIMEOUT,
                            extra_headers: dict | None = None) -> ChatResult:
    url = _chat_url(base_url)
    payload = []
    if system:
        payload.append({"role": "system", "content": system})
    payload.extend(messages)
    headers = {"Authorization": f"Bearer {api_key}"}
    if extra_headers:
        headers.update(extra_headers)
    try:
        r = httpx.post(url, json={"model": model, "messages": payload},
                        headers=headers, timeout=_timeout(timeout), **_net(url))
        _raise_for_status(r, f"provider at {url}")
        r.raise_for_status()
    except httpx.HTTPError as exc:
        raise ProviderError(f"provider request failed: {exc}", status=_status_of(exc)) from exc
    data = r.json()
    choice = (data.get("choices") or [{}])[0]
    text = ((choice.get("message") or {}).get("content", "")) or ""
    usage = data.get("usage") or {}
    return ChatResult(text=text, raw=data,
                       prompt_tokens=usage.get("prompt_tokens"),
                       completion_tokens=usage.get("completion_tokens"))


#: Paths a gateway serves the OpenAI API at, under a model's address or the host.
_API_PREFIXES = ("", "/v1", "/openai/v1", "/openai", "/api/v1")


def _model_ids(base_url: str, api_key: str) -> list[str]:
    try:
        r = httpx.get(base_url + "/models", headers={"Authorization": f"Bearer {api_key}"},
                      timeout=_timeout(10.0), **_net(base_url))
        return [str(m["id"]) for m in r.json()["data"]] if r.status_code == 200 else []
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        return []


def route_hint(base_url: str, api_key: str, model: str, *, budget: float = 45.0) -> str:
    """After a 404 of Test connection: which address of the SAME host serves
    the chat API, and under which model ID, so nobody has to guess the path."""
    p = urlsplit(_chat_url(base_url).removesuffix("/chat/completions"))
    path = next((p.path.removesuffix(x) for x in _API_PREFIXES if x and p.path.endswith(x)), p.path)
    roots = [path]
    while path:
        path = path.rpartition("/")[0]
        roots.append(path)
    end, tried, found = time.monotonic() + budget, [], []
    for route in dict.fromkeys(root + x for root in roots for x in _API_PREFIXES):
        if time.monotonic() > end:
            break
        url = f"{p.scheme}://{p.netloc}{route}"
        tried.append(route or "/")
        try:
            res = chat_openai_compatible(url, api_key, model, "", [{"role": "user", "content": "ping"}],
                                         timeout=15.0)
            if res.raw.get("choices"):
                return f"SATOM found the address that answers. Set Base URL to: {url}"
            continue
        except ProviderError as exc:
            status, answer = exc.status, str(exc).partition("returned HTTP ")[2] or str(exc)
        except (ValueError, AttributeError):  # 200 with a web page: not the API
            continue
        ids = _model_ids(url, api_key)
        if ids:
            found.append(f"Base URL {url} exists and lists these model IDs, set Model to one: "
                         + ", ".join(ids[:20]))
        elif status not in (404, 405) or (model and model in answer.replace(route, "")):
            found.append(f"Base URL {url} answers: {answer[:200]}")
    if found:
        return "SATOM tried other addresses on this host. " + "\n".join(found[:5])
    return ("SATOM also tried these paths on this host and none serves the chat API: "
            + ", ".join(tried) + ". Copy the endpoint that ends in /chat/completions from the "
            "gateway's own endpoint list; if it is there, ask its operator whether this client "
            "may use the model.")


def chat_anthropic(base_url: str, api_key: str, model: str, system: str,
                    messages: list[dict], *, timeout: float = DEFAULT_TIMEOUT) -> ChatResult:
    url = base_url.rstrip("/") + "/v1/messages"
    body = {
        "model": model,
        "max_tokens": 4096,
        "messages": [{"role": m["role"], "content": m["content"]} for m in messages
                     if m.get("role") in ("user", "assistant")],
    }
    if system:
        body["system"] = system
    headers = {
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
    }
    try:
        r = httpx.post(url, json=body, headers=headers, timeout=_timeout(timeout),
                       **_net(url))
        _raise_for_status(r, f"provider at {url}")
        r.raise_for_status()
    except httpx.HTTPError as exc:
        raise ProviderError(f"provider request failed: {exc}", status=_status_of(exc)) from exc
    data = r.json()
    parts = data.get("content") or []
    text = "".join(p.get("text", "") for p in parts if isinstance(p, dict) and p.get("type") == "text")
    usage = data.get("usage") or {}
    return ChatResult(text=text, raw=data,
                       prompt_tokens=usage.get("input_tokens"),
                       completion_tokens=usage.get("output_tokens"))


def send(kind: str, *, base_url: str, api_key: str, model: str, system: str,
          messages: list[dict], timeout: float = DEFAULT_TIMEOUT) -> ChatResult:
    """Single dispatch point — the ONE place a provider kind maps to a
    function, so adding a fourth kind is one branch here, not a hunt through
    the view for every call site."""
    if kind == "ollama":
        return chat_ollama(base_url, model, system, messages, timeout=timeout)
    if kind == "openai":
        return chat_openai_compatible(base_url, api_key, model, system, messages, timeout=timeout)
    if kind == "anthropic":
        return chat_anthropic(base_url, api_key, model, system, messages, timeout=timeout)
    raise ProviderError(f"unknown provider kind {kind!r}")


# ---------------------------------------------------------------------------
# streaming
# ---------------------------------------------------------------------------
# Each ``stream_*`` is a generator yielding ``("delta", str)`` for every text
# chunk and finally exactly one ``("done", ChatResult)`` carrying the full
# text and whatever usage the provider reported.
#
# Streaming exists for two reasons, and the second is the one that matters:
#   1. the operator sees the answer forming instead of a frozen page, and
#   2. **Stop can be honest.** Closing the response body closes the socket to
#      the provider, so generation actually ends. A cancel button that only
#      stopped the browser waiting would leave the model running, the tokens
#      billed and the reply landing on the next page load — a control that
#      does not control anything, which is worse than having no button.


def _sse_data_lines(response):
    """Yield the JSON payload of each ``data:`` line of an SSE body.

    ``event:`` lines are deliberately ignored: both SSE providers here also
    carry a ``type`` inside the JSON, so parsing one field instead of
    correlating two lines removes a whole class of framing bug."""
    for line in response.iter_lines():
        if not line or not line.startswith("data:"):
            continue
        blob = line[5:].strip()
        if not blob or blob == "[DONE]":
            continue
        try:
            yield json.loads(blob)
        except (ValueError, TypeError):
            continue


def _raise_for_status(response, label: str) -> None:
    """Raise with the provider's own explanation of a 4xx/5xx: httpx leaves the
    body out of its message, and a 404 for a wrong path and one for an unknown
    model differ only there. (A streamed error body is not read by default.)"""
    if response.status_code < 400:
        return
    response.read()
    detail = (response.text or "").strip()[:300]
    raise ProviderError(
        f"{label} returned HTTP {response.status_code}"
        + (f": {detail}" if detail else ""), status=response.status_code)


def stream_ollama(base_url: str, model: str, system: str, messages: list[dict],
                   *, timeout: float = DEFAULT_TIMEOUT):
    url = base_url.rstrip("/") + "/api/chat"
    payload = ([{"role": "system", "content": system}] if system else []) + list(messages)
    parts: list[str] = []
    prompt_tokens = completion_tokens = None
    try:
        with httpx.stream("POST", url, timeout=_timeout(timeout), **_net(url),
                           json={"model": model, "messages": payload, "stream": True}) as r:
            _raise_for_status(r, "Ollama")
            for line in r.iter_lines():
                if not line.strip():
                    continue
                try:
                    data = json.loads(line)
                except (ValueError, TypeError):
                    continue
                chunk = (data.get("message") or {}).get("content") or ""
                if chunk:
                    parts.append(chunk)
                    yield ("delta", chunk)
                if data.get("done"):
                    prompt_tokens = data.get("prompt_eval_count")
                    completion_tokens = data.get("eval_count")
    except httpx.HTTPError as exc:
        raise ProviderError(f"Ollama request failed: {exc}", status=_status_of(exc)) from exc
    yield ("done", ChatResult(text="".join(parts), raw={},
                               prompt_tokens=prompt_tokens,
                               completion_tokens=completion_tokens))


def stream_openai_compatible(base_url: str, api_key: str, model: str, system: str,
                              messages: list[dict], *, timeout: float = DEFAULT_TIMEOUT,
                              extra_headers: dict | None = None):
    url = _chat_url(base_url)
    payload = ([{"role": "system", "content": system}] if system else []) + list(messages)
    headers = {"Authorization": f"Bearer {api_key}"}
    if extra_headers:
        headers.update(extra_headers)

    def body(with_usage: bool) -> dict:
        b = {"model": model, "messages": payload, "stream": True}
        if with_usage:
            # OpenAI reports usage on a streamed call only when asked. It is
            # requested optimistically and dropped on a 400 (below) because
            # ``kind="openai"`` also covers gateways that reject unknown
            # fields outright — losing a token count is a smaller failure than
            # losing streaming on the deployments this kind exists to serve.
            b["stream_options"] = {"include_usage": True}
        return b

    parts: list[str] = []
    prompt_tokens = completion_tokens = None
    for attempt, with_usage in enumerate((True, False)):
        parts = []
        try:
            with httpx.stream("POST", url, json=body(with_usage), headers=headers,
                               timeout=_timeout(timeout), **_net(url)) as r:
                if r.status_code == 400 and with_usage:
                    r.read()
                    continue  # retry once without stream_options
                _raise_for_status(r, "provider")
                for data in _sse_data_lines(r):
                    choices = data.get("choices") or []
                    if choices:
                        chunk = ((choices[0].get("delta") or {}).get("content")) or ""
                        if chunk:
                            parts.append(chunk)
                            yield ("delta", chunk)
                    usage = data.get("usage") or {}
                    if usage:
                        prompt_tokens = usage.get("prompt_tokens", prompt_tokens)
                        completion_tokens = usage.get("completion_tokens", completion_tokens)
        except httpx.HTTPError as exc:
            raise ProviderError(f"provider request failed: {exc}", status=_status_of(exc)) from exc
        break
    yield ("done", ChatResult(text="".join(parts), raw={},
                               prompt_tokens=prompt_tokens,
                               completion_tokens=completion_tokens))


def stream_anthropic(base_url: str, api_key: str, model: str, system: str,
                      messages: list[dict], *, timeout: float = DEFAULT_TIMEOUT):
    url = base_url.rstrip("/") + "/v1/messages"
    body = {
        "model": model,
        "max_tokens": 4096,
        "stream": True,
        "messages": [{"role": m["role"], "content": m["content"]} for m in messages
                     if m.get("role") in ("user", "assistant")],
    }
    if system:
        body["system"] = system
    headers = {
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
    }
    parts: list[str] = []
    prompt_tokens = completion_tokens = None
    try:
        with httpx.stream("POST", url, json=body, headers=headers, timeout=_timeout(timeout),
                          **_net(url)) as r:
            _raise_for_status(r, "provider")
            for data in _sse_data_lines(r):
                kind = data.get("type")
                if kind == "content_block_delta":
                    chunk = (data.get("delta") or {}).get("text") or ""
                    if chunk:
                        parts.append(chunk)
                        yield ("delta", chunk)
                elif kind == "message_start":
                    usage = ((data.get("message") or {}).get("usage")) or {}
                    prompt_tokens = usage.get("input_tokens", prompt_tokens)
                    completion_tokens = usage.get("output_tokens", completion_tokens)
                elif kind == "message_delta":
                    usage = data.get("usage") or {}
                    if "output_tokens" in usage:
                        completion_tokens = usage["output_tokens"]
                elif kind == "error":
                    err = (data.get("error") or {}).get("message") or "stream error"
                    raise ProviderError(f"provider request failed: {err}")
    except httpx.HTTPError as exc:
        raise ProviderError(f"provider request failed: {exc}", status=_status_of(exc)) from exc
    yield ("done", ChatResult(text="".join(parts), raw={},
                               prompt_tokens=prompt_tokens,
                               completion_tokens=completion_tokens))


def stream(kind: str, *, base_url: str, api_key: str, model: str, system: str,
            messages: list[dict], timeout: float = DEFAULT_TIMEOUT):
    """Streaming twin of :func:`send`, and the same single dispatch point."""
    if kind == "ollama":
        return stream_ollama(base_url, model, system, messages, timeout=timeout)
    if kind == "openai":
        return stream_openai_compatible(base_url, api_key, model, system, messages,
                                         timeout=timeout)
    if kind == "anthropic":
        return stream_anthropic(base_url, api_key, model, system, messages, timeout=timeout)
    raise ProviderError(f"unknown provider kind {kind!r}")
