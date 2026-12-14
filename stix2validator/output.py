import io
import logging
import re
import threading

from colorama import Fore, Style, init

init(autoreset=True)
_GREEN = Fore.GREEN
_YELLOW = Fore.YELLOW
_RED = Fore.RED + Style.BRIGHT
_VERBOSE = False
_SILENT = False
_FORMAT_LOCK = threading.RLock()
_ANSI_RE = re.compile(r'\x1b\[[0-9;]*m')

logger = logging.getLogger(__name__)


def set_level(verbose_output=False):
    """Set the output level for the application.
    If ``verbose_output`` is False then the application does not print
    informational messages to stdout; only results or fatal errors are printed
    to stdout.
    """
    global _VERBOSE
    _VERBOSE = verbose_output


def set_silent(silence_output=False):
    """Set the silent flag for the application.
    If ``silence_output`` is True then the application does not print
    any messages to stdout.
    """
    global _SILENT
    _SILENT = silence_output


def error(msg):
    """Print a message to the stderr prepended by '[X]' and calls
    ```sys.exit(status)``.

    Args:
        msg: The error message to print.

    """
    logger.error(_RED + "[X] %s\n" % str(msg))


def info(msg):
    """Print a message to stdout, prepended by '[-]'.

    Note:
        If the application is not running in verbose mode, this function will
        return immediately and no message will be printed.

    Args:
        msg: The message to print.

    """
    if not _VERBOSE:
        return

    logger.info("[-] %s" % msg)


def print_level(log_function, fmt, level, *args):
    """Print a formatted message to stdout prepended by spaces. Useful for
    printing hierarchical information, like bullet lists.

    Note:
        If the application is running in "Silent Mode"
        (i.e., ``_SILENT == True``), this function will return
        immediately and no message will be printed.

    Args:
        log_function: The function that will be called to output the formatted
            message.
        fmt (str): A Python formatted string.
        level (int): Used to determing how many spaces to print. The formula
            is ``'    ' * level ``.
        *args: Variable length list of arguments. Values are plugged into the
            format string.

    Examples:
        >>> print_level("%s %d", 0, "TEST", 0)
        TEST 0
        >>> print_level("%s %d", 1, "TEST", 1)
            TEST 1
        >>> print_level("%s %d", 2, "TEST", 2)
                TEST 2

    """
    if _SILENT:
        return

    msg = fmt % args
    spaces = '    ' * level
    log_function("%s%s" % (spaces, msg))


def print_fatal_results(results, level=0):
    """Print fatal errors that occurred during validation runs.
    """
    print_level(logger.critical, _RED + "[X] Fatal Error: %s", level, results.error)


def print_schema_results(results, level=0):
    """Print JSON Schema validation errors to stdout.

    Args:
        results: An instance of ObjectValidationResults.
        level: The level at which to print the results.

    """
    for error in results.errors:
        print_level(logger.error, _RED + "[X] %s", level, error)


def print_warning_results(results, level=0):
    """Print warning messages found during validation.
    """
    marker = _YELLOW + "[!] "

    for warning in results.warnings:
        print_level(logger.warning, marker + "Warning: %s", level, warning)


def print_horizontal_rule():
    """Print a horizontal rule.

    Note:
        If the application is running in "Silent Mode"
        (i.e., ``_SILENT == True``), this function will return
        immediately and nothing will be printed.
    """

    if _SILENT:
        return

    logger.info("=" * 80)


def print_results_header(identifier, is_valid):
    """Print a header for the results of either a file or an object.

    """
    print_horizontal_rule()
    print_level(logger.info, "[-] Results for: %s", 0, identifier)

    if is_valid:
        marker = _GREEN + "[+]"
        verdict = "Valid"
        log_func = logger.info
    else:
        marker = _RED + "[X]"
        verdict = "Invalid"
        log_func = logger.error
    print_level(log_func, "%s STIX JSON: %s", 0, marker, verdict)


def print_object_results(obj_result):
    """Print the results of validating an object.

    Args:
        obj_result: An ObjectValidationResults instance.

    """
    print_results_header(obj_result.object_id, obj_result.is_valid)

    if obj_result.warnings:
        print_warning_results(obj_result, 1)
    if obj_result.errors:
        print_schema_results(obj_result, 1)


def print_file_results(file_result):
    """Print the results of validating a file.

    Args:
        file_result: A FileValidationResults instance.

    """
    print_results_header(file_result.filepath, file_result.is_valid)

    for object_result in file_result.object_results:
        if object_result.warnings:
            print_warning_results(object_result, 1)
        if object_result.errors:
            print_schema_results(object_result, 1)

    if file_result.fatal:
        print_fatal_results(file_result.fatal, 1)


def _normalize_results(results, func_name):
    """Wrap a single results object in a list and check that every item can
    log itself.
    """
    if not isinstance(results, list):
        results = [results]

    for r in results:
        if not callable(getattr(r, 'log', None)):
            raise ValueError('Argument to %s() must be a list of '
                             'FileValidationResults or ObjectValidationResults.'
                             % func_name)
    return results


def print_results(results):
    """Print `results` (the results of validation) to stdout.

    Args:
        results: A list of FileValidationResults or ObjectValidationResults
                 instances.

    """
    for r in _normalize_results(results, 'print_results'):
        r.log()


def format_results(results, color=False):
    """Return `results` (the results of validation) as a string, formatted
    exactly like :func:`print_results` displays them.

    Nothing is printed, and the result does not depend on the logging
    configuration of the application (including a disabled logger) or on the
    "silent" setting. Calls are serialized with a lock, but the function
    temporarily redirects the module's logger, so it is not meant to be used
    while other threads print validation results at the same time.

    Args:
        results: A list of FileValidationResults or ObjectValidationResults
                 instances.
        color (bool): If True, keep the ANSI color codes that
                 :func:`print_results` uses. Defaults to False, which returns
                 plain text.

    Returns:
        str: The formatted results, one line per message.

    """
    global _SILENT
    results = _normalize_results(results, 'format_results')

    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    handler.setFormatter(logging.Formatter('%(message)s'))

    # format_results() temporarily redirects this module's logger, so calls
    # are serialized. Messages that other threads log through the output
    # functions at the same time are not guaranteed to be kept out of the
    # result or to reach their normal destination.
    with _FORMAT_LOCK:
        old_handlers = logger.handlers[:]
        old_state = (logger.level, logger.propagate, logger.disabled, _SILENT)
        old_disable = logging.root.manager.disable
        logger.handlers = [handler]
        logger.setLevel(logging.DEBUG)
        logger.propagate = False
        logger.disabled = False
        logging.disable(logging.NOTSET)
        _SILENT = False
        try:
            for r in results:
                r.log()
        finally:
            logging.disable(old_disable)
            logger.handlers = old_handlers
            logger.setLevel(old_state[0])
            logger.propagate, logger.disabled, _SILENT = old_state[1:]

    text = buf.getvalue()
    if not color:
        text = _ANSI_RE.sub('', text)
    return text
