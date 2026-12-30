import asyncio
import json
import os
from typing import Any, Dict, List, Optional

from yaml import safe_load
from config import PROMPTS_FILE, DEFAULT_LLM_MODEL
import httpx

from advising.finding import Finding, HostAdvisories, identity_from_result
from advising.retrieval import format_evidence, lookup_advisories
from utils.logger import Logger
from constants import AdvisorConstants


class LLMConfigurationError(RuntimeError):
    """Raised when no endpoint or key is configured and interactive prompting is not allowed."""


class LLMRequestError(RuntimeError):
    """Raised when a Chat Completions request fails, times out, or returns an unusable body."""


def load_prompts(prompt_type: str) -> Dict[str, str]:
    """
    Load prompts from the prompts.yaml file based on the prompt_type.

    Args:
        prompt_type (str): 'advise_attack_prompt', 'summarize_discoveries_prompt', etc.

    Returns:
        Dict[str, str]: Dictionary containing 'system' and 'user' prompts.
    """
    with open(PROMPTS_FILE, 'r') as prompts_file:
        prompts_data = safe_load(prompts_file)
    return prompts_data.get(prompt_type, {})


class LLMClient:
    """
    Shared plumbing for any OpenAI-compatible Chat Completions endpoint.

    Interactive credential prompting is opt-in because a request handler can neither block on input()
    nor recover from it: web callers pass interactive=False and get LLMConfigurationError instead.
    """

    DEFAULT_REQUEST_TIMEOUT = 180  # seconds; long POC generations need headroom before degrading

    def __init__(self,
                 api_key: Optional[str] = None,
                 api_url: Optional[str] = None,
                 model: Optional[str] = None,
                 request_timeout: Optional[int] = None,
                 interactive: bool = True,
                 optional: bool = False):
        self.logger = Logger(__name__).get_logger()

        self.api_url, self.api_key = self._resolve_credentials(api_url, api_key, interactive, optional)
        # True when an endpoint and key are available, so a caller can skip model work entirely
        # rather than issue a request that is certain to fail.
        self.configured = bool(self.api_url and self.api_key)
        self.model = model or os.getenv('LLM_MODEL', DEFAULT_LLM_MODEL)
        self.request_timeout = request_timeout or self.DEFAULT_REQUEST_TIMEOUT
        # Prompt/completion tokens summed across this client's requests, for cost reporting.
        self.usage = {'prompt_tokens': 0, 'completion_tokens': 0}
        self.headers = {
            'Authorization': f'Bearer {self.api_key}',
            'Content-Type': 'application/json',
        }

    def _resolve_credentials(self, api_url: Optional[str], api_key: Optional[str],
                             interactive: bool, optional: bool = False) -> tuple:
        """
        Resolves the endpoint and key from arguments or the environment.

        Args:
            api_url (str): Chat Completions URL, if already known.
            api_key (str): Bearer token, if already known.
            interactive (bool): Whether missing values may be collected with input().

        Returns:
            tuple: The resolved (api_url, api_key) pair.

        Raises:
            LLMConfigurationError: If a value is missing and prompting is disabled.
        """
        api_url = api_url or os.getenv('LLM_URL')
        api_key = api_key or os.getenv('LLM_KEY')

        if optional and not (api_url and api_key):
            # The caller can run without the model (advisory lookup and ranking need no key), so a
            # missing endpoint is reported through `configured`, not raised.
            return api_url, api_key

        if not interactive and not (api_url and api_key):
            missing = [name for name, value in (('LLM_URL', api_url), ('LLM_KEY', api_key)) if not value]
            raise LLMConfigurationError(f"Missing LLM configuration: {', '.join(missing)}")

        if not api_url:
            self.logger.error(AdvisorConstants.API_URL_ERROR)
            while not api_url:
                api_url = input("PLEASE ENTER THE LLM CHAT COMPLETIONS URL: ")

        if not api_key:
            self.logger.error(AdvisorConstants.API_KEY_ERROR)
            while not api_key:
                api_key = input("PLEASE ENTER THE LLM API KEY: ")

        return api_url, api_key

    def complete(self, messages: List[Dict[str, str]]) -> str:
        """
        Sends a chat completion request and returns the reply text.

        Args:
            messages (list): Chat messages in OpenAI 'role'/'content' form.

        Returns:
            str: The model's reply.

        Raises:
            LLMRequestError: If the request fails, times out, or the body has no usable reply.
        """
        return self.complete_message(messages).get('content') or ''

    def complete_message(self, messages: List[Dict[str, Any]],
                         tools: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        """
        Sends a chat completion request and returns the whole assistant message.

        The message is returned unflattened because a tool-calling turn has no `content`: the model
        asks for a function instead, and the caller has to see `tool_calls` to run it. Flattening to
        text here would silently turn a tool request into an empty answer.

        Args:
            messages (list): Chat messages in OpenAI 'role'/'content' form, including any prior
                `assistant` messages carrying `tool_calls` and the `tool` messages that answered them.
            tools (list): OpenAI function definitions, or None for a plain completion.

        Returns:
            dict: The assistant message, with `content`, `tool_calls` and `reasoning_content`.

        Raises:
            LLMRequestError: If the request fails, times out, or the body has no usable message.
        """
        json_data: Dict[str, Any] = {'model': self.model, 'messages': messages}
        if tools:
            json_data['tools'] = tools
            json_data['tool_choice'] = 'auto'

        async def _request_completion():
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    url=self.api_url,
                    json=json_data,
                    headers=self.headers,
                    timeout=self.request_timeout,
                )
                response.raise_for_status()
                return response.json()

        try:
            body = asyncio.run(_request_completion())
            self._record_usage(body.get('usage') if isinstance(body, dict) else None)
            message = body["choices"][0]["message"]
        except (httpx.HTTPError, KeyError, IndexError, TypeError, ValueError) as error:
            # ValueError covers a non-JSON body; dict/list access errors cover a malformed reply.
            raise LLMRequestError(str(error)) from error
        if not isinstance(message, dict):
            raise LLMRequestError('The reply did not contain a message object.')
        return message

    def _record_usage(self, usage):
        """Adds one response's reported token counts to this client's running total."""
        if not isinstance(usage, dict):
            return
        for key in ('prompt_tokens', 'completion_tokens'):
            value = usage.get(key)
            if isinstance(value, int) and not isinstance(value, bool):
                self.usage[key] += value


class Advisor(LLMClient):
    """
    Advisor class that prepares the reports by summarizing discoveries and providing attack advice,
    leveraging any OpenAI-compatible Chat Completions endpoint (a self-hosted LLM or OpenAI itself).
    """

    def __init__(self,
                 discovery_result,
                 title,
                 api_key=None,
                 api_url=None,
                 model=None,
                 request_timeout=None,
                 interactive=True,
                 finding=None,
                 optional=True):
        super().__init__(api_key=api_key, api_url=api_url, model=model,
                         request_timeout=request_timeout, interactive=interactive, optional=optional)

        self.full_discovery_result = discovery_result
        self.discovery_result = " ".join(discovery_result.split()[:2000])
        self.title = title
        self.finding = finding
        self.advisories = HostAdvisories(getattr(finding, 'host', '') or '')

    def _query_api(self, messages: List[Dict[str, str]]) -> str:
        """
        Queries the LLM Chat Completions endpoint, returning a placeholder instead of raising on failure.

        A single slow or failing request must not abort a whole scan, so network, timeout and HTTP errors
        are logged and degraded into AdvisorConstants.LLM_REQUEST_FAILED for that one report section.

        Args:
            messages (list): Chat messages in OpenAI 'role'/'content' form.

        Returns:
            str: The model's reply, or a placeholder message when the request fails.
        """
        try:
            return self.complete(messages)
        except LLMRequestError as error:
            self.logger.error(f"LLM request failed: {error!r}")
            return AdvisorConstants.LLM_REQUEST_FAILED

    def advise_attack(self, evidence_block: str) -> str:
        """
        Formulates a query and sends it to the OpenAI API to receive advice on potential attacks.

        Args:
            evidence_block (str): Authoritative records the model is allowed to cite, or 'none'.

        Returns:
            str: Advice on potential attacks from the API.
        """
        self.logger.info(AdvisorConstants.ADVICE_ATTACK)
        prompts = load_prompts('advise_attack_prompt')
        messages = [
            {
                'role': 'system',
                'content': prompts['system'],
            },
            {
                'role': 'user',
                'content': prompts['user'].format(discovery_result=self.discovery_result,
                                                  evidence=evidence_block),
            },
        ]
        return self._query_api(messages)

    def summarize_discoveries(self, evidence_block: str) -> str:
        """
        Formulates a query and sends it to the OpenAI API to summarize the discoveries made during the scan.

        Args:
            evidence_block (str): Authoritative records the model is allowed to cite, or 'none'.

        Returns:
            str: Summarized discoveries from the API.
        """
        self.logger.info(AdvisorConstants.DISCOVERIES)
        prompts = load_prompts('summarize_discoveries_prompt')
        messages = [
            {
                'role': 'system',
                'content': prompts['system'],
            },
            {
                'role': 'user',
                'content': prompts['user'].format(discovery_result=self.discovery_result,
                                                  evidence=evidence_block),
            },
        ]
        return self._query_api(messages)

    def prepare_report(self, enable_prose: bool = True) -> Dict:
        """
        Builds the report payload: a finding, model prose, and the advisories retrieved for it.

        The advisory list is produced before either LLM call. The model is given that same text and
        told to cite it; it cannot add records. The finding carries the ranked candidates as fields,
        so an authorized run adds a proof of concept instead of replacing the ranking.

        The records themselves are not written here. They are stored once per host in `run.json`,
        and the finding refers to them by id, so two services on one host that matched the same
        advisory do not each carry a copy of it.

        The advisory lookup and the ranked candidates need no language model. Prose is written only
        when one is configured and `enable_prose` is set; otherwise its sections are left empty and
        the structured report still stands on its own.

        Args:
            enable_prose (bool): Write the model prose sections. Ignored when no model is configured.

        Returns:
            dict: The report payload.
        """
        lookup = lookup_advisories(self.full_discovery_result)
        evidence_block = format_evidence(lookup.records)
        write_prose = enable_prose and self.configured
        discoveries = self.summarize_discoveries(evidence_block) if write_prose else ''
        advise = self.advise_attack(evidence_block) if write_prose else ''

        self.logger.info(AdvisorConstants.HTML_REPORT)

        finding = self.finding or self._finding_from_discovery()
        finding.advisories = list(lookup.records)
        finding.advisory_reason = "" if lookup.records else lookup.reason
        finding.advisory_match = lookup.match
        self.advisories = HostAdvisories(finding.host)
        self.advisories.add(finding.port, lookup.records)

        self.full_discovery_result = json.loads(self.full_discovery_result)
        if "script" in self.full_discovery_result:
            for k, v in self.full_discovery_result["script"].items():
                self.full_discovery_result[k] = v
            del self.full_discovery_result["script"]

        return {
            "title": self.title,
            "finding": finding.to_dict(),
            "discoveries": discoveries,
            "advise": advise,
            "full_discovery_result": self.full_discovery_result
        }

    def _finding_from_discovery(self) -> Finding:
        """
        Builds a finding when the caller did not supply one, so the payload always has the same shape.

        Returns:
            Finding: A finding with no candidates.
        """
        parsed = json.loads(self.full_discovery_result) if isinstance(self.full_discovery_result, str) else {}
        if not isinstance(parsed, dict):
            parsed = {}
        return Finding.from_identity(identity_from_result(parsed))
