class AdvisorConstants:
    API_KEY_ERROR = "LLM_KEY NOT SET AS AN ENVIRONMENT VARIABLE"
    API_URL_ERROR = "LLM_URL NOT SET AS AN ENVIRONMENT VARIABLE"
    ADVICE_ATTACK = "Advising attack based on the discovery result."
    DISCOVERIES = "Summarizing the discoveries."
    HTML_REPORT = "Preparing the HTML report."
    LLM_REQUEST_FAILED = "LLM request failed; this section is unavailable (see logs)."


class RetrievalConstants:
    """Caps and copy for advisory lookup. No API key is required; NVD calls stay inside the public quota."""

    EMPTY = "none"
    NO_EVIDENCE = "No authoritative record was retrieved for this service."
    # Required by NIST whenever an application calls the NVD API.
    NVD_NOTICE = ("This product uses data from the NVD API but is not endorsed or certified by the NVD.")
    MAX_CVE_IDS = 3
    MAX_RECORDS = 8
    MAX_SUMMARY_CHARS = 500
    MAX_TITLE_CHARS = 200
    MAX_REFERENCES = 4
    MAX_CWE_IDS = 3
    MAX_VECTOR_CHARS = 120
    KEYWORD_RESULTS = 3

    # Why a service ended up with no advisory. Stored with the finding so a skipped lookup is not
    # indistinguishable from a lookup that ran and found nothing.
    REASON_NO_PRODUCT = "The scan reported no product or version, so no advisory lookup ran."
    REASON_GENERIC_SERVICE = "The service name is too generic to search, so no advisory lookup ran."
    REASON_USELESS_VERSION = "The reported version is not usable, so no advisory lookup ran."
    REASON_SOURCE_LIMITED = "The advisory source was rate limited, so the lookup was skipped."
    REASON_FAILED = "The advisory lookup failed; the report was still written."
    REASON_NONE_FOUND = "The advisory lookup returned no matching record."
    MATCH_VERSIONLESS_CPE = (
        "The CPE had no version, so this advisory match may be broader than the service that was scanned."
    )
    REQUEST_TIMEOUT = 15  # seconds; NVD is routinely slower than this, a down host must not stall the scan
    NVD_MAX_ATTEMPTS = 3  # total tries for one NVD query after a transport failure
    NVD_RETRY_DELAY = 1.0  # seconds; multiplied by the attempt number between tries
    # Public NVD quota is 5 requests per rolling 30 seconds. A key raises it to 50.
    NVD_WINDOW_SECONDS = 30
    NVD_WINDOW_BUDGET = 5
    NVD_WINDOW_BUDGET_WITH_KEY = 50
    GENERIC_SERVICES = frozenset({
        "http", "https", "ssl", "ssl/http", "http-proxy", "ssh", "ftp", "smtp", "domain",
        "tcpwrapped", "unknown", "tcp", "udp", "msrpc", "netbios-ssn", "microsoft-ds",
        "rpcbind", "imap", "pop3", "ldap", "ntp",
    })
    USELESS_VERSIONS = frozenset({"-", "?", "unknown", "null", "none", "n/a"})

class ReportQaConstants:
    ANSWERING = "Answering report question: {question}"
    EMPTY_QUESTION = "Please enter a question about this report."
    QUESTION_TOO_LONG = "That question is too long; please keep it under {limit} characters."
    NOT_CONFIGURED = "Question answering is unavailable because the LLM endpoint is not configured."
    LLM_FAILED = "The language model could not answer that question; please try again."
    MAX_CONTEXT_CHARS = 12000
    REQUEST_TIMEOUT = 60  # seconds; a person waiting on a form gets a prompt failure, not a 3-minute stall


class EngageChatConstants:
    """Caps and copy for discussing a finding in the workspace chat tab.

    The chat answers from the engagement's committed record, so the caps here bound what one
    question may carry, not what the model is allowed to say about the target.
    """

    EMPTY_QUESTION = "Type a question about this finding first."
    QUESTION_TOO_LONG = "That question is too long; please keep it under {limit} characters."
    MAX_QUESTION_CHARS = 2000
    MAX_QUESTION_TURNS = 12
    NOT_CONFIGURED = ("Chat is unavailable because the LLM endpoint is not configured. Set LLM_URL "
                      "and LLM_KEY, then restart the server.")
    LLM_FAILED = "The language model could not answer that question; please try again."
    EMPTY_REPLY = "The language model returned an empty reply; please try again."
    # The node's own record plus its neighbours, the engagement's scope and any linked evidence.
    MAX_CONTEXT_CHARS = 14000
    MAX_EVIDENCE_CHARS = 2000
    MAX_EVIDENCE_ITEMS = 6
    MAX_NEIGHBOURS = 40
    REQUEST_TIMEOUT = 120  # seconds; agent turns may run several tool steps
    MAX_AGENT_STEPS = 8
    MAX_AGENT_LIST = 25
    MAX_TOOL_OUTPUT_CHARS = 3500
    HTTP_TIMEOUT_SEC = 30
    MAX_HTTP_DOWNLOAD = 256 * 1024
    MAX_HTTP_BODY = 4096
    MAX_HTTP_HEADERS = 12
    MAX_HTTP_HEADER_VALUE = 512


class AttackModeConstants:
    # Scope
    SCOPE_REQUIRED = "A scan needs at least one in-scope CIDR or IP address (e.g. 10.10.10.0/24)."
    INVALID_SCOPE_ENTRY = "'{entry}' is not a valid CIDR range or IP address."
    EMPTY_TARGET = "No target was given."
    HOSTNAME_NOT_ALLOWED = ("'{host}' is not an IP address. Hostnames are not accepted because resolving "
                            "them could point outside the authorized scope.")
    SCOPE_LINE = "Authorized scope: {scope}"
    UNBOUNDED_SCOPE = ("Scope {scope} authorizes every address. Re-run with a narrower scope for a real "
                       "assessment.")

    # Planning
    EMPTY_MODEL_REPLY = "The planner returned an empty reply."
    UNPARSEABLE_MODEL_REPLY = "The planner reply was not a JSON action I could understand."
    UNSUPPORTED_ACTION = "'{action}' is not a supported action."
    MISSING_TARGET = "The '{action}' action needs a host."
    MISSING_PORT = "The '{action}' action needs a port."
    MISSING_MODULE = "The 'run_exploit' action needs a module path."
    LLM_FAILED = "The planner could not be reached; no action was taken."
    PLAN_HEADER = "Proposed action: {description}"
    PLAN_REASONING = "Planner reasoning: {message}"
    NO_MESSAGE = "(none given)"

    # Policy
    OUT_OF_SCOPE = "{host} is outside the authorized scope ({scope}); refusing."
    NO_MODULES_AUTHORIZED = ("Active exploitation is not authorized. Re-run with --authorize-module "
                            "<module/path> or --authorize-all-modules to permit execution.")
    MODULE_NOT_AUTHORIZED = ("Module '{module}' is not authorized. Only modules named with "
                            "--authorize-module may run.")
    AUTHORIZED_MODULES = "Authorized modules: {modules}"
    AUTHORIZE_ALL_MODULES = ("Authorized modules: all ranked candidates eligible for execution "
                             "(version-confirmed exploits and auxiliaries)")
    NO_AUTHORIZED_MODULES = "Authorized modules: none (recon and suggestions only)"
    AUTO_APPROVE_ON = "Confirmation: off (--auto-approve); scope and module authorization still apply"
    AUTO_APPROVE_OFF = "Confirmation: on (each action is shown before it runs)"

    # Execution
    SCAN_STARTED = "Scanning {host} for the {count} most common ports..."
    SCAN_EMPTY = "No open ports were found on {host}."
    SCAN_FOUND = "Found {count} open port(s) on {host}."
    TCPWRAPPED_WARNING = ("Warning: version detection returned tcpwrapped for every open port on "
                          "{host}; service names are unverified.")
    SUGGEST_UNKNOWN_SERVICE = "No discovery data for {host}:{port}; scan that host first."
    SERVICE_PROTOCOL_AMBIGUOUS = ("{host}:{port} was found on both TCP and UDP; name the protocol.")
    SUGGEST_NONE = "No candidate modules matched the discovered service on {host}:{port}."
    SUGGEST_ADVISORIES = "Advisories retrieved: {count}"
    RUN_RESULT = "{module} -> {outcome}"
    RUN_NO_SESSION = "{module} produced no session against {host}:{port}."
    RUN_UNKNOWN_SERVICE = ("No discovery data for {host}:{port}; scan that host before running a module.")
    MODULE_NOT_VERSION_CONFIRMED = ("Refusing to run '{module}' against {host}:{port}: it is not a "
                                    "version-confirmed candidate for the discovered service.")

    # Confirmation
    CONFIRM_PROMPT = "Run this action? [y/N] "
    DECLINED = "Declined; the action was not run."

    # Loop
    EXIT_HINT = "Type 'exit' to leave interactive mode."
    INTERACTIVE_BANNER = ("Interactive attack mode. Every action is checked against the scope above; "
                          "in-scope actions can be declined before they run.")
    FINISHED = "Assessment finished."


class DecisionRankConstants:
    """Baseten mammoth via SystemOne. The chat-completions route cannot rank candidates."""

    API_URL = "https://inference.baseten.co/v1/systemone"
    MODEL = "decision-models/baseten-mammoth-27b-latest"
    # One yes/no question per module. A noul question counts as two options, and a request
    # allows 512 options, so 128 questions stays inside the limit with margin.
    MAX_QUESTIONS = 128
    # Yes-probability. The model does not make the keep/drop decision; this cutoff does.
    NOUL_CUTOFF = 0.5
    # A label part in more than this share of module paths names a category ("http"), not a
    # service, so the shortlist matches the whole label instead of that part.
    FRAGMENT_MAX_SHARE = 0.05
    # Mammoth's context is 16,000 tokens per question, shared state included. SystemOne
    # rejects a question that does not fit instead of truncating it, which would discard
    # the whole batch. Descriptions in the index are far below this cap.
    MAX_DESCRIPTION_CHARS = 4000
    REQUEST_TIMEOUT = 60  # seconds; a stalled rank must fall back, not hold the scan
    UNKNOWN_VERSIONS = frozenset({"", "-", "?", "unknown", "null", "none", "n/a"})
    UNCONFIGURED = "BASETEN_API_KEY is not set; ranking candidates with the local heuristic."
    REQUEST_FAILED = "Decision model request failed; ranking candidates with the local heuristic."
    # Stored on a coverage row. "none" means the shortlist was empty, so neither method ranked.
    METHOD_BASETEN = "baseten"
    METHOD_HEURISTIC = "heuristic"
    METHOD_NONE = "none"


class FindingConstants:
    """The one finding shape written by a batch scan and kept by the interactive session."""

    # A candidate is ranked, then version-confirmed by a text match, and only becomes executed when an
    # authorized module returned a session. A proof of concept exists only in that last state.
    STATUS_RANKED = "ranked"
    STATUS_VERSION_CONFIRMED = "version-confirmed"
    STATUS_EXECUTED = "executed"


class ExploitManagerConstants:
    START_MSF = "Starting MSF..."
    MSF_SUCCESSFUL = "MSF successfully started."
    MSF_ERROR = "MSF failed to start!"
    MSF_TIMEDOUT = "Timed out waiting for MSF service to start!"
    NO_HOST_OPTION = "The module has no host option, so it was not launched."
    NO_SESSION = "The module ran but opened no session."
    # Prefix for the reason MSF itself gave. Kept separate from NO_SESSION so the two are
    # never confused: this one says the module reported a failure, and why.
    MODULE_FAILED = "The module reported a failure: {reason}"
    MODULE_FAILED_UNKNOWN = "The module reported a failure but gave no reason."
    # module.results answers shortly after execute(); a brief wait is enough to read it.
    RESULT_RETRIES = 3
    RESULT_DELAY_SECONDS = 2
    AUXILIARY_PREFIX = "auxiliary/"
    AUXILIARY_SESSION = "The auxiliary module opened a session."
    AUXILIARY_NO_SESSION = "The auxiliary module ran but opened no session."
    # An auxiliary login sweep tries credential pairs for minutes; waiting on the MSF job
    # (below) bounds the poll, and this ceiling stops a hung job from stalling the scan.
    AUXILIARY_WAIT_SECONDS = 300
    AUXILIARY_POLL_SECONDS = 5

class ScannerConstants:
    """Bounds and names for the two-pass nmap scan. UDP and IPv6 stay off unless the operator asks."""

    HOST_TIMEOUT = "120s"
    MAX_RETRIES = 2
    SCRIPT_TIMEOUT = "30s"
    TIMING = "-T3"
    # TCP connect scan: the same probe the previous one-shot command used, without version detection.
    TCP_SCAN = "-sT"
    # OS fingerprinting. nmap quits without privileges when this is passed, so pass two adds
    # it only when the process runs as root (the Docker image does; a desktop shell does not).
    OS_DETECTION = "-O"
    UDP_SCAN = "-sU"
    DISCOVERY_SCRIPTS = "--script=discovery"
    # nmap's name for a port whose version probes were all answered with a reset. It is a
    # probe failure, not a service identity.
    UNIDENTIFIED_SERVICE = "tcpwrapped"
    IPV6_FLAG = "-6"
    PASS1_XML = "nmap-pass1-{protocol}-{target}-{start}-{end}.xml"
    PASS2_XML = "nmap-pass2-{protocol}-{host}.xml"
    PASS2_PORT_XML = "nmap-pass2-{protocol}-{host}-{port}.xml"
    FOLLOWUP_XML = "nmap-check-{host}-{port}-{check}.xml"
    IPV6_REQUIRED = "IPv6 targets need --ipv6."
    UNKNOWN_CHECK = "'{check}' is not an allowlisted follow-up check."
    CHECK_HOST_OUTSIDE = "{host} is not one of the scan targets."
    CHECK_SERVICE_MISMATCH = "Check '{check}' does not apply to service '{service}' on port {port}."
    FOLLOWUP_FAILED = "Follow-up check {check} failed for {host}:{port}; the banner was kept."
    # A follow-up is chosen by one of these names; the scanner builds the nmap arguments.
    # The brute-force entries are request-only: they appear in no SERVICE_CHECKS list, so they
    # run only when a caller explicitly asks for one (run_followup), never as part of a scan.
    # The vuln category is not an entry.
    BRUTE_CHECKS = frozenset({"ftp-brute", "ssh-brute", "mysql-brute"})
    BRUTE_SCRIPT_TIMEOUT = "180s"
    FOLLOWUP_CHECKS = {
        "http-title": frozenset({"http", "https", "http-proxy", "ssl/http", "http-alt"}),
        "http-headers": frozenset({"http", "https", "http-proxy", "ssl/http", "http-alt"}),
        "ssl-cert": frozenset({"https", "ssl/http", "ssl"}),
        "ftp-anon": frozenset({"ftp"}),
        "ftp-syst": frozenset({"ftp"}),
        "ssh-hostkey": frozenset({"ssh"}),
        "ssh2-enum-algos": frozenset({"ssh"}),
        "smb-os-discovery": frozenset({"microsoft-ds", "netbios-ssn"}),
        "smb-security-mode": frozenset({"microsoft-ds", "netbios-ssn"}),
        "smtp-commands": frozenset({"smtp"}),
        "ftp-brute": frozenset({"ftp"}),
        "ssh-brute": frozenset({"ssh"}),
        "mysql-brute": frozenset({"mysql"}),
    }
    SERVICE_CHECKS = {
        "http": ("http-title", "http-headers"),
        "http-proxy": ("http-title", "http-headers"),
        "http-alt": ("http-title", "http-headers"),
        "https": ("http-title", "http-headers", "ssl-cert"),
        "ssl/http": ("http-title", "http-headers", "ssl-cert"),
        "ssl": ("ssl-cert",),
        "ftp": ("ftp-anon", "ftp-syst"),
        "ssh": ("ssh-hostkey", "ssh2-enum-algos"),
        "microsoft-ds": ("smb-os-discovery", "smb-security-mode"),
        "netbios-ssn": ("smb-os-discovery", "smb-security-mode"),
        "smtp": ("smtp-commands",),
    }
    TLS_PORTS = frozenset({443, 8443})


class PenetrationTesterConstants:
    START_SCAN = "Starting scan and report process."
    RUN_DIRECTORY = "Writing this scan to {path}"
    REPORT_SAVED = "Saved report for {host}:{port} to {path}"
    DROPPED_DISCOVERY = "Dropping {host}:{port}; it is not an in-scope IP address."
    SCAN_FAILED = "Could not record the failed scan."
    STATUS_RUNNING = "running"
    STATUS_COMPLETED = "completed"
    STATUS_FAILED = "failed"
    RUN_FILE = "run.json"


class CoverageConstants:
    """Per-host coverage stored in run.json, and the summary written from those rows."""

    LOOKUP_RAN = "ran"
    LOOKUP_SKIPPED = "skipped"
    LOOKUP_FAILED = "failed"
    LOOKUP_PENDING = "pending"

    SCAN_FAILED = "The scan did not finish."
    NO_HOSTS = "The scan reported no hosts."
    PORTS_NOT_PROBED = "Only the first {requested} of {total} listed ports were probed."
    OS_MATCH = "OS: {name} ({accuracy}% match)."
    CHECKED = "Checked {count} {noun}."
    NO_ADVISORIES = "No advisories were stored."
    STORED_ADVISORIES = "Stored advisories:"


class ScanServiceConstants:
    """Copy for the scan engine the viewer and the workspace share."""

    STAGE_SCANNING = "Scanning"
    STAGE_ANALYZING = "Analyzing services"
    STAGE_IMPORTING = "Importing results"
    CANCELLED = "The scan was canceled."
    SUMMARY_CANCELLED = "The scan was canceled before it finished."


class CompareConstants:
    """Copy and CLI errors for opening a saved run and comparing two runs."""

    SCAN_NOT_FOUND = "Scan {run!r} was not found."
    SERVE_NO_SCOPE = "--serve opens saved runs and does not take --scope."
    SERVE_NO_INTERACTIVE = "--serve cannot be combined with --interactive."
    SERVE_NO_NO_SERVE = "--serve cannot be combined with --no-serve."
    SERVE_NO_MODULES = "--serve does not run modules."
    SERVE_NO_SCAN_FLAGS = "--serve does not scan."
    AUTHORIZE_ALL_CONFLICTS = "Use --authorize-all-modules or --authorize-module, not both."

