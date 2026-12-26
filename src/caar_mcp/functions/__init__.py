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
from caar_mcp.functions.manifest import (
    MANIFEST_VERSION,
    sign_tool_manifest,
    sign_tool_manifest_async,
    verify_published_tool_list,
    verify_tool_manifest,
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
from caar_mcp.functions.schema import ArgumentValidator, validate_arguments
from caar_mcp.functions.remote import (
    function_asgi_app,
    function_http_server,
    get_manifest,
    post_function_call,
    service_manifest_url,
)

__all__ = [
    "ANTHROPIC_FORMAT",
    "FUNCTIONS_VERSION",
    "FunctionCaller",
    "FunctionRegistry",
    "FunctionVerifier",
    "MANIFEST_VERSION",
    "OPENAI_FORMAT",
    "ArgumentValidator",
    "RegisteredFunction",
    "attested_function",
    "function_asgi_app",
    "function_http_server",
    "function_result_wire",
    "get_manifest",
    "issue_function_capcert",
    "parse_model_call",
    "post_function_call",
    "service_manifest_url",
    "sign_tool_manifest",
    "sign_tool_manifest_async",
    "verify_published_tool_list",
    "verify_tool_list",
    "verify_tool_manifest",
    "validate_arguments",
]
