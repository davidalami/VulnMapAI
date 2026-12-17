import asyncio
import json
import os
from typing import Dict, List, Optional

from yaml import safe_load
from config import PROMPTS_FILE, DEFAULT_LLM_MODEL
import httpx

from advising.retrieval import format_evidence, retrieve_evidence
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
                 interactive: bool = True):
        self.logger = Logger(__name__).get_logger()

        self.api_url, self.api_key = self._resolve_credentials(api_url, api_key, interactive)
        self.model = model or os.getenv('LLM_MODEL', DEFAULT_LLM_MODEL)
        self.request_timeout = request_timeout or self.DEFAULT_REQUEST_TIMEOUT
        self.headers = {
            'Authorization': f'Bearer {self.api_key}',
            'Content-Type': 'application/json',
        }

    def _resolve_credentials(self, api_url: Optional[str], api_key: Optional[str],
                             interactive: bool) -> tuple:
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
        json_data = {'model': self.model, 'messages': messages}

        async def _request_completion():
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    url=self.api_url,
                    json=json_data,
                    headers=self.headers,
                    timeout=self.request_timeout,
                )
                response.raise_for_status()
                return response.json()["choices"][0]["message"]['content']

        try:
            return asyncio.run(_request_completion())
        except (httpx.HTTPError, KeyError, IndexError, TypeError, ValueError) as error:
            # ValueError covers a non-JSON body; dict/list access errors cover a malformed reply.
            raise LLMRequestError(str(error)) from error


class Advisor(LLMClient):
    """
    Advisor class that prepares the reports by summarizing discoveries and providing attack advice,
    leveraging any OpenAI-compatible Chat Completions endpoint (a self-hosted LLM or OpenAI itself).
    """

    def __init__(self,
                 discovery_result,
                 title,
                 exploits,
                 api_key=None,
                 api_url=None,
                 model=None,
                 request_timeout=None,
                 interactive=True):
        super().__init__(api_key=api_key, api_url=api_url, model=model,
                         request_timeout=request_timeout, interactive=interactive)

        self.full_discovery_result = discovery_result
        self.discovery_result = " ".join(discovery_result.split()[:2000])
        self.title = title
        self.exploits = exploits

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

    def prepare_report(self) -> Dict:
        """
        Builds the report payload: model prose plus the authoritative records retrieved for this service.

        The evidence list is produced before either LLM call and stored as-is. The model is given that
        same text and told to cite it; it cannot add records.

        Returns:
            dict: The report payload, including an 'evidence' list.
        """
        evidence = retrieve_evidence(self.full_discovery_result)
        evidence_block = format_evidence(evidence)
        discoveries = self.summarize_discoveries(evidence_block)
        advise = self.advise_attack(evidence_block)

        self.logger.info(AdvisorConstants.HTML_REPORT)

        self.full_discovery_result = json.loads(self.full_discovery_result)
        if "script" in self.full_discovery_result:
            for k, v in self.full_discovery_result["script"].items():
                self.full_discovery_result[k] = v
            del self.full_discovery_result["script"]

        return {
            "title": self.title,
            "exploits": list(self.exploits),
            "discoveries": discoveries,
            "advise": advise,
            "evidence": evidence,
            "full_discovery_result": self.full_discovery_result
        }
