import json
from typing import Any, Dict

from advising.finding import candidate_lines
from advising.llm import LLMClient, LLMConfigurationError, LLMRequestError, load_prompts
from advising.retrieval import format_evidence
from utils.logger import Logger
from constants import ReportQaConstants


class ReportQuestionError(RuntimeError):
    """Raised when a question cannot be answered, with a message suitable for showing to the user."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def exploit_lines(exploits) -> list:
    """
    Normalizes a report's exploits or candidates field to a list of display strings.

    Candidates are fields now, so a dict is rendered with its confidence and relevance. Reports written
    before that change stored one '<br>'-joined string, and rendering a string with Jinja's join()
    iterates its characters, so both shapes are accepted here.

    Args:
        exploits: A list of candidate dicts, a list of strings, a '<br>'-joined string, or None.

    Returns:
        list: One string per exploit, with empty entries dropped.
    """
    return candidate_lines(exploits)


def build_report_context(report: Dict[str, Any]) -> str:
    """
    Flattens a stored report into the plain-text context an LLM needs to answer questions about it.

    Reports are written by the scanner and then re-read from disk, so every value is stringified and the
    whole block is length-capped: a single discovery field can hold an unbounded Nmap script dump.

    Args:
        report (dict): A report payload as produced by Advisor.prepare_report().

    Returns:
        str: The report rendered as labelled sections, truncated to ReportQaConstants.MAX_CONTEXT_CHARS.
    """
    finding = report.get('finding') if isinstance(report.get('finding'), dict) else {}
    sections = [
        ("Report title", report.get('title') or "unknown"),
        # Near the top so a long raw scan cannot push the citations past the context cap.
        ("Evidence", format_evidence(report.get('evidence'))),
        ("Finding status", finding.get('status') or "unknown"),
        ("Advisory lookup", finding.get('advisory_reason') or "an advisory was retrieved"),
        ("Discovery summary", report.get('discoveries') or "unavailable"),
        ("Attack advice", report.get('advise') or "unavailable"),
        ("Exploit candidates", "\n".join(
            exploit_lines(report.get('exploits') or finding.get('candidates'))) or "none"),
        ("Raw scan result", json.dumps(report.get('full_discovery_result') or {}, indent=2, default=str)),
    ]
    context = "\n\n".join(f"## {heading}\n{body}" for heading, body in sections)
    return context[:ReportQaConstants.MAX_CONTEXT_CHARS]


class ReportQuestionAnswerer:
    """
    Answers free-form questions about one already-generated report.

    The report is supplied by the caller rather than the request body, so the model only ever sees scan
    output this server produced, and configuration problems surface as ReportQuestionError instead of
    blocking the request on input() or crashing the page.
    """

    MAX_QUESTION_CHARS = 2000

    def __init__(self, report: Dict[str, Any], client: LLMClient = None):
        self.report = report
        self.logger = Logger(__name__).get_logger()
        self.context = build_report_context(report)
        self._client = client

    @property
    def client(self) -> LLMClient:
        """
        Lazily builds the LLM client so a missing configuration only breaks Q&A, never report viewing.
        """
        if self._client is None:
            # interactive=False: a web request must fail fast rather than wait on a stdin prompt.
            self._client = LLMClient(interactive=False,
                                     request_timeout=ReportQaConstants.REQUEST_TIMEOUT)
        return self._client

    def answer(self, question: str) -> str:
        """
        Answers a question about the report.

        Args:
            question (str): The user's question.

        Returns:
            str: The model's answer.

        Raises:
            ReportQuestionError: If the question is empty/oversized or the LLM call fails.
        """
        # A non-string body field (a list or number) is treated as no question rather than crashing.
        question = question.strip() if isinstance(question, str) else ""
        if not question:
            raise ReportQuestionError(ReportQaConstants.EMPTY_QUESTION)
        if len(question) > self.MAX_QUESTION_CHARS:
            raise ReportQuestionError(ReportQaConstants.QUESTION_TOO_LONG.format(
                limit=self.MAX_QUESTION_CHARS))

        prompts = load_prompts('answer_report_question_prompt')
        messages = [
            {'role': 'system', 'content': prompts['system']},
            {'role': 'user', 'content': prompts['user'].format(report_context=self.context,
                                                                question=question)},
        ]

        self.logger.info(ReportQaConstants.ANSWERING.format(question=question[:80]))
        try:
            return self.client.complete(messages)
        except LLMConfigurationError as error:
            self.logger.error(f"Report Q&A is not configured: {error}")
            raise ReportQuestionError(ReportQaConstants.NOT_CONFIGURED, status=503) from error
        except LLMRequestError as error:
            self.logger.error(f"Report Q&A request failed: {error!r}")
            raise ReportQuestionError(ReportQaConstants.LLM_FAILED, status=502) from error
