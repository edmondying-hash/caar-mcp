"""CAAR attestation for plain LLM function calling.

Register a Python function, pin its binding digest in a CapCert, and refuse a
tool list whose name, description, or schema drifted before a model sees it.
The caller then signs a hop. The verifier checks that hop and the live
function before it runs, and returns a signed receipt.

No model provider is contacted. OpenAI and Anthropic appear only as the JSON
shapes of tool lists and tool calls.
"""

from caar_mcp.functions.dispatch import (
    FUNCTIONS_VERSION,
    FunctionCaller,
    FunctionVerifier,
    function_result_wire,
    parse_model_call,
)
from caar_mcp.functions.registry import (
    ANTHROPIC_FORMAT,
    OPENAI_FORMAT,
    FunctionRegistry,
    RegisteredFunction,
    attested_function,
    issue_function_capcert,
    verify_tool_list,
)
from caar_mcp.functions.remote import function_asgi_app, function_http_server, post_function_call

__all__ = [
    "ANTHROPIC_FORMAT",
    "FUNCTIONS_VERSION",
    "FunctionCaller",
    "FunctionRegistry",
    "FunctionVerifier",
    "OPENAI_FORMAT",
    "RegisteredFunction",
    "attested_function",
    "function_asgi_app",
    "function_http_server",
    "function_result_wire",
    "issue_function_capcert",
    "parse_model_call",
    "post_function_call",
    "verify_tool_list",
]
