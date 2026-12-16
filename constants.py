class AdvisorConstants:
    API_KEY_ERROR = "LLM_KEY NOT SET AS AN ENVIRONMENT VARIABLE"
    API_URL_ERROR = "LLM_URL NOT SET AS AN ENVIRONMENT VARIABLE"
    ADVICE_ATTACK = "Advising attack based on the discovery result."
    DISCOVERIES = "Summarizing the discoveries."
    HTML_REPORT = "Preparing the HTML report."
    LLM_REQUEST_FAILED = "LLM request failed; this section is unavailable (see logs)."

class ReportQaConstants:
    ANSWERING = "Answering report question: {question}"
    EMPTY_QUESTION = "Please enter a question about this report."
    QUESTION_TOO_LONG = "That question is too long; please keep it under {limit} characters."
    NOT_CONFIGURED = "Question answering is unavailable because the LLM endpoint is not configured."
    LLM_FAILED = "The language model could not answer that question; please try again."
    MAX_CONTEXT_CHARS = 12000
    REQUEST_TIMEOUT = 60  # seconds; a person waiting on a form gets a prompt failure, not a 3-minute stall


class ExploitManagerConstants:
    START_MSF = "Starting MSF..."
    MSF_SUCCESSFUL = "MSF successfully started."
    MSF_ERROR = "MSF failed to start!"
    MSF_TIMEDOUT = "Timed out waiting for MSF service to start!"

class PenetrationTesterConstants:
    CLEAN_SCAN = "Cleaning results from previous scan..."
    START_SCAN = "Starting scan and report process."
    

