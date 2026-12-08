# app/services/message_handler.py

"""Message Handler for A2A message/send

Handles message/send JSON-RPC requests from A2A clients, extracting the interpreted
parameters and conversation history from the parts array.
"""

import asyncio
import logging
import re
import uuid
from datetime import UTC, datetime
from typing import Any

import httpx

from app.core.config import settings
from app.core.errors import ClientInputError, RequestTimeoutError, new_error_id, safe_webhook_target
from app.core.exceptions import GitHubMCPError
from app.core.push_url import validate_push_url
from app.llm.errors import LLMRateLimitError
from app.models.a2a import (
    A2AArtifact,
    A2AMessage,
    A2ATask,
    ArtifactPart,
    MessagePart,
    TaskStatus,
    task_dict_to_v1_response,
)
from app.services.code_analyzer import CodeAnalyzerService
from app.utils.formatters import SummaryFormatter
from app.utils.markdown import format_cwe_reference, sanitize_markdown

logger = logging.getLogger(__name__)


def _http_status(error: BaseException) -> int | None:
    """HTTP status carried by an exception, if it has one (httpx, SDK errors)."""
    for holder in (error, getattr(error, "response", None)):
        status = getattr(holder, "status_code", None)
        if isinstance(status, int):
            return status
    return None


# Webhook statuses after which one short "failed" post may still succeed (P1-22)
_PUSH_RETRY_STATUSES = frozenset({413, 429})


def _error_category(error: BaseException | None) -> str:
    """Sort an exception into "push", "rate_limit", "github" or "other" (P1-20, P1-21).

    By type and HTTP status only. The message text is never read: it can carry an
    error id or any other digits ("404", "429") that say nothing about the cause.
    """
    if error is None:
        return "other"
    # P1-21: an httpx error here comes from posting to the client's own webhook (the
    # model and GitHub clients don't use httpx errors). A 429 from the webhook is the
    # webhook's rate limit, not ours, so this check must come before the status check.
    if isinstance(error, httpx.HTTPError):
        return "push"
    if isinstance(error, LLMRateLimitError) or _http_status(error) == 429:
        return "rate_limit"
    if isinstance(error, GitHubMCPError):
        return "github"
    return "other"


def _user_message(category: str, error_id: str) -> str:
    """Client-facing text for an error category. Fixed text plus the error id only."""
    if category == "rate_limit":
        return (
            "⚠️ **Analysis Temporarily Unavailable**\n\n"
            "I've hit my API rate limit while analyzing this PR. This is a temporary issue.\n\n"
            "**What happened:**\n"
            "- The AI service has throttled requests due to high usage\n"
            "- This typically resets within a few minutes\n\n"
            "**What you can do:**\n"
            "1. ⏰ Wait 5-10 minutes and try again\n"
            "2. 🔄 Ask me to analyze the PR again later\n\n"
            f"_Error id: {error_id}_"
        )
    if category == "github":
        return (
            "❌ **Unable to Access Pull Request**\n\n"
            "I couldn't fetch the PR data from GitHub.\n\n"
            "**Possible reasons:**\n"
            "- The PR URL might be incorrect\n"
            "- The repository might be private (I need access)\n"
            "- GitHub API might be temporarily unavailable\n\n"
            "**What you can do:**\n"
            "1. ✅ Verify the PR URL is correct\n"
            "2. 🔑 Ensure I have access to private repositories (if applicable)\n"
            "3. 🔄 Try again in a few moments\n\n"
            f"_Error id: {error_id}_"
        )
    if category == "push":
        return (
            "❌ **Could Not Deliver the Result**\n\n"
            "I finished (or tried to finish) the review, but your push notification "
            "webhook did not accept the result.\n\n"
            "**What you can do:**\n"
            "1. 🔎 Check that your webhook URL is reachable and accepts the request\n"
            "2. 🔄 Send the request again\n\n"
            f"_Error id: {error_id}_"
        )
    return (
        "❌ **Analysis Failed**\n\n"
        "I encountered an unexpected error while analyzing this PR.\n\n"
        "**What you can do:**\n"
        "1. 🔄 Try again - it might be a temporary issue\n"
        "2. 📝 If the problem persists, please report this error id\n\n"
        f"_Error id: {error_id}_"
    )


def _apply_push_auth(headers: dict[str, str], push_config: dict[str, Any]) -> None:
    """Attach push notification headers for A2A v1.0 and v0.3 configs.

    In A2A v1.0 (`TaskPushNotificationConfig`), `token` is sent in
    `X-A2A-Notification-Token` and `authentication.credentials` holds the
    credential for `Authorization` as `<scheme> <credentials>`. In v0.3,
    `authentication.schemes` is a list (first entry used). `token` supplies the Bearer
    credential when `credentials` is unset.
    """
    raw_token = push_config.get("token")
    token = raw_token if isinstance(raw_token, str) and raw_token else None
    if token:
        headers["X-A2A-Notification-Token"] = token

    auth = push_config.get("authentication")
    auth_dict = auth if isinstance(auth, dict) else {}
    raw_creds = auth_dict.get("credentials")
    credentials = raw_creds if isinstance(raw_creds, str) and raw_creds else None
    # v1.0 has one `scheme`; v0.3 has a `schemes` list, of which the first is used
    scheme = auth_dict.get("scheme")
    schemes = auth_dict.get("schemes")
    if not (isinstance(scheme, str) and scheme):
        scheme = schemes[0] if isinstance(schemes, list) and schemes else None
    if not (isinstance(scheme, str) and scheme):
        return
    # Same as the a2a-sdk push sender: `Authorization: <scheme> <credentials>`. A scheme
    # without credentials sends nothing, except Bearer which falls back to `token`.
    secret = credentials
    if secret is None and scheme.lower() == "bearer":
        secret = token
    if secret:
        headers["Authorization"] = f"{scheme} {secret}"


def _is_text_part(part: dict[str, Any]) -> bool:
    return part.get("kind") == "text" or ("kind" not in part and "text" in part)


def _is_data_part(part: dict[str, Any]) -> bool:
    return part.get("kind") == "data" or ("kind" not in part and "data" in part)


def _check_message_shape(message_id: Any, task_id: Any, context_id: Any, parts: Any) -> None:
    """Reject message fields of the wrong type before they are used (P2-10).

    Fixed messages only: they go back to the caller, so never echo the values.
    """
    if (message_id is not None and not isinstance(message_id, str)) or (
        task_id is not None and not isinstance(task_id, str)
    ):
        raise ClientInputError("messageId and taskId must be strings")
    # Checked before any review runs: a bad contextId used to fail only when the task
    # was built, after the review (P2-10 review)
    if context_id is not None and not isinstance(context_id, str):
        raise ClientInputError("contextId must be a string")
    if not isinstance(parts, list):
        raise ClientInputError("message.parts must be an array")
    for part in parts:
        if not isinstance(part, dict):
            raise ClientInputError("each message part must be an object")
        if _is_text_part(part) and not isinstance(part.get("text", ""), str):
            raise ClientInputError("a text part's text must be a string")


class MessageHandler:
    """Handles incoming A2A messages via message/send"""
    
    def __init__(self, analyzer: CodeAnalyzerService | None = None):
        self.analyzer = analyzer if analyzer is not None else CodeAnalyzerService()
        self.formatter = SummaryFormatter()
        self._background_tasks: set[asyncio.Task] = set()
    
    async def handle_message_send(
        self,
        message: dict[str, Any],
        configuration: dict[str, Any] | None = None,
        *,
        v1_format: bool = False,
    ) -> dict[str, Any]:
        """
        Handle message/send JSON-RPC method
        
        Expected message structure:
        {
            "kind": "message",
            "role": "user",
            "parts": [
                {
                    "kind": "text",
                    "text": "Lagos, Nigeria"  # interpreted request text / extracted params
                },
                {
                    "kind": "data",
                    "data": [...]  # Last 20 messages for context
                }
            ],
            "messageId": "...",
            "taskId": "..."  # Optional
        }
        
        Args:
            message: A2A message object
            configuration: Optional message/send configuration (blocking, pushNotificationConfig)
            
        Returns:
            A2A Task response
        """
        # P1-25: a non-object configuration is the caller's mistake: Invalid params,
        # not an internal error from calling .get on a string or list
        if configuration is not None and not isinstance(configuration, dict):
            raise ClientInputError("configuration must be an object")
        # P1-26: the same for the message itself, before any .get on it
        if not isinstance(message, dict):
            raise ClientInputError("message must be an object")
        # Client-supplied ids: !r and a cap, so a newline can't forge a log line (P1-26)
        logger.info(f"Handling message/send: {message.get('messageId')!r:.100}")
        if configuration:
            has_push = bool(
                configuration.get("pushNotificationConfig")
                or configuration.get("taskPushNotificationConfig")
            )
            logged_keys = [str(k)[:60] for k in sorted(configuration.keys(), key=str)[:20]]
            # Never log the configuration itself: pushNotificationConfig carries a bearer token
            logger.info(
                "Configuration received: keys=%s, has_push_config=%s",
                logged_keys,
                has_push,
            )

        # Parse message without mutating caller's dict
        raw_message_id = message.get("messageId")
        raw_task_id = message.get("taskId")
        raw_context_id = message.get("contextId")
        parts = message.get("parts", [])
        # P2-10: wrong shapes are the caller's mistake, so Invalid params (-32602), not
        # an internal error from calling .get or .strip on the wrong type
        _check_message_shape(raw_message_id, raw_task_id, raw_context_id, parts)
        message_id = (
            raw_message_id if isinstance(raw_message_id, str) and raw_message_id else str(uuid.uuid4())
        )
        task_id = (
            raw_task_id if isinstance(raw_task_id, str) and raw_task_id else str(uuid.uuid4())
        )
        context_id = (
            raw_context_id if isinstance(raw_context_id, str) and raw_context_id else str(uuid.uuid4())
        )

        # Extract text and data across all parts (v0.3 kind=... or v1.0 flat part fields)
        text_parts = [
            part.get("text", "").strip()
            for part in parts
            if _is_text_part(part) and part.get("text", "").strip()
        ]
        interpreted_text = "\n".join(text_parts) if text_parts else None

        conversation_history: list[dict[str, Any]] = []
        for part in parts:
            if _is_data_part(part):
                data = part.get("data", [])
                if isinstance(data, list):
                    conversation_history = data
                    break

        logger.info(f"Interpreted text length: {len(interpreted_text or '')} chars")
        logger.info(f"Conversation history length: {len(conversation_history)}")
        
        # Determine intent and extract PR URL
        pr_url = self._extract_pr_url(interpreted_text, conversation_history)
        
        if not pr_url:
            # No PR URL found - ask user for it
            return await self._create_input_required_response(
                task_id=task_id,
                message_id=message_id,
                prompt="Please provide a GitHub Pull Request URL to analyze (e.g., https://github.com/owner/repo/pull/123)",
                context_id=context_id,
            )
        
        # Honor the client's blocking / returnImmediately setting and push config (v0.3 and v1.0)
        if configuration:
            if "blocking" in configuration:
                is_blocking = configuration.get("blocking", True)
            elif "returnImmediately" in configuration:
                return_imm = configuration.get("returnImmediately", False)
                if not isinstance(return_imm, bool):
                    raise ClientInputError("configuration.returnImmediately must be a boolean")
                is_blocking = not return_imm
            else:
                is_blocking = True
            push_config = configuration.get("pushNotificationConfig") or configuration.get(
                "taskPushNotificationConfig"
            )
        else:
            is_blocking = True
            push_config = None
        
        logger.info(f"Request mode: blocking={is_blocking}, has_webhook={push_config is not None}")

        msg_with_context = {**message, "contextId": context_id}
        
        # WEBHOOK MODE: Non-blocking mode with real PR analysis
        if not is_blocking and push_config:
            # Reject before any work starts (P1-07): only allowlisted, public https
            # URLs may receive review results. Raises PushUrlRejected, which the
            # JSON-RPC layer returns as Invalid params.
            await validate_push_url(push_config.get("url") if isinstance(push_config, dict) else None)
            logger.info(f"Non-blocking mode: analyzing {pr_url!r:.200} in background, result will be pushed to webhook")
            
            # Start background task for real analysis
            # Keep a strong reference: the event loop holds tasks weakly, so an
            # unreferenced task can be garbage-collected before it finishes.
            bg_task = asyncio.create_task(
                self._process_and_push_safe(
                    pr_url=pr_url,
                    task_id=task_id,
                    message_id=message_id,
                    message=msg_with_context,
                    push_config=push_config,
                    v1_format=v1_format,
                )
            )
            self._background_tasks.add(bg_task)
            bg_task.add_done_callback(self._background_tasks.discard)
            
            # Return MESSAGE (not Task) for immediate response
            accepting_msg = A2AMessage(
                messageId=str(uuid.uuid4()),
                role="agent",
                parts=[
                    MessagePart(
                        kind="text",
                        text=f"🔄 Analyzing PR now! I'll send you the complete security and performance review shortly...\n\n📎 {pr_url}"
                    )
                ],
                kind="message",
                taskId=task_id,
                contextId=context_id,
                timestamp=datetime.now(UTC).isoformat()
            )
            
            # Return message as result (NOT Task object)
            result = accepting_msg.model_dump(mode="json", exclude_none=True)
            if "kind" not in result:
                result["kind"] = "message"
            
            logger.info("✅ Returned 'working' message - real analysis will happen in background")
            return result
        
        # BLOCKING MODE: no push config, or blocking requested. Return the finished task.
        logger.info(f"Blocking mode: analyzing {pr_url!r:.200} and returning the completed task")
        # Bounded (P1-15): a hung model or GitHub call must not hold the request open
        # forever. Cancelling stops the review; the caller can retry or use non-blocking.
        limit = settings.A2A_BLOCKING_TIMEOUT_SECONDS
        try:
            return await asyncio.wait_for(
                self._analyze_and_return(pr_url, task_id, message_id, msg_with_context),
                timeout=limit,
            )
        except TimeoutError:
            logger.warning(f"Blocking review timed out after {limit:g}s")
            retry_hint = (
                "returnImmediately=true and a taskPushNotificationConfig"
                if v1_format
                else "blocking=false and a pushNotificationConfig"
            )
            raise RequestTimeoutError(
                f"The review did not finish within {limit:g} seconds. Retry, or send the "
                f"request with {retry_hint} to get the result when it is ready."
            ) from None

    async def handle_v1_send_message(
        self,
        message: dict[str, Any],
        configuration: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        tenant: str | None = None,
    ) -> dict[str, Any]:
        """Handle A2A v1.0 SendMessage method and return a SendMessageResponse dict."""
        if metadata is not None and not isinstance(metadata, dict):
            raise ClientInputError("metadata must be an object")
        if tenant is not None and not isinstance(tenant, str):
            raise ClientInputError("tenant must be a string")
        v03_result = await self.handle_message_send(
            message=message,
            configuration=configuration,
            v1_format=True,
        )
        return task_dict_to_v1_response(v03_result)

    async def _process_and_push_safe(
        self,
        pr_url: str,
        task_id: str,
        message_id: str,
        message: dict[str, Any],
        push_config: dict[str, Any],
        *,
        v1_format: bool = False,
    ):
        """Wrapper for _process_and_push with comprehensive error handling"""
        logger.info(f"🚀 _process_and_push_safe STARTED for PR: {pr_url!r:.200}")
        try:
            logger.info(f"Background task started for PR: {pr_url!r:.200}")
            logger.info(f"Task details - ID: {task_id!r:.100}, Message: {message_id!r:.100}")
            logger.info(f"Push config available: {bool(push_config)}")
            
            await self._process_and_push(
                pr_url,
                task_id,
                message_id,
                message,
                push_config,
                v1_format=v1_format,
            )
            logger.info(f"Background task completed successfully for PR: {pr_url!r:.200}")
        except Exception as e:
            error_id = new_error_id()
            logger.error(
                f"Fatal error in background task [error_id={error_id}] for PR {pr_url!r:.200}: "
                f"{type(e).__name__}",
            )
            # Try to push the error to the client's webhook
            try:
                await self._push_error(
                    task_id,
                    message_id,
                    message,
                    push_config,
                    e,
                    error_id,
                    v1_format=v1_format,
                )
            except Exception as push_error:
                logger.error(f"Failed to push error to webhook: {type(push_error).__name__}")

    async def _push_error(
        self,
        task_id: str,
        message_id: str,
        message: dict[str, Any],
        push_config: dict[str, Any],
        error: BaseException | None,
        error_id: str | None = None,
        *,
        v1_format: bool = False,
    ):
        """Push error result to the client's push notification webhook

        The exception is used only to pick a user-friendly category, by its type and
        HTTP status (P1-20), never by its text. Its text is never sent to the client or
        logged; the client gets error_id.
        """
        error_id = error_id or new_error_id()
        logger.info(f"Pushing error for task {task_id!r:.100} [error_id={error_id}]")

        # Determine error type and create user-friendly message
        category = _error_category(error)
        if category == "push" and not isinstance(error, httpx.HTTPStatusError):
            # P1-21: the webhook did not answer at all (connect error, TLS, reset), so a
            # second post to the same URL would fail the same way. A webhook that
            # answered with an error status (413 too large, 429, 5xx) is worth one
            # more try: the error message is much smaller than the result.
            logger.warning(f"Not pushing an error to an unreachable webhook [error_id={error_id}]")
            return
        if category == "push" and isinstance(error, httpx.HTTPStatusError):
            # P1-22: only 413 (too large) and 429 (rate limited) are cases where a much
            # smaller message can succeed. Any other status (5xx, 3xx, 4xx) can mean the
            # webhook stored the result and then failed, and a second post with
            # state "failed" for the same task id would overwrite a delivered result.
            status = error.response.status_code
            if status not in _PUSH_RETRY_STATUSES:
                logger.warning(
                    f"Not pushing an error after webhook status {status} [error_id={error_id}]; "
                    "the server keeps no copy of the result, so the client may get no reply"
                )
                return
        user_message = _user_message(category, error_id)

        resolved_context_id = message.get("contextId") or str(uuid.uuid4())
        error_msg = A2AMessage(
            messageId=str(uuid.uuid4()),
            role="agent",
            parts=[
                MessagePart(
                    kind="text",
                    text=user_message
                )
            ],
            kind="message",
            taskId=task_id,
            contextId=resolved_context_id,
            timestamp=datetime.now(UTC)
        )
        
        # Create error artifact (some A2A clients don't display the message if artifacts=[])
        error_artifact = A2AArtifact(
            artifactId=str(uuid.uuid4()),
            name="Error Report",
            parts=[
                ArtifactPart(
                    kind="text",
                    text=f"# ❌ PR Analysis Error\n\n{user_message}\n\n---\n*Error occurred at {datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}*"
                )
            ]
        )
        
        task_obj = A2ATask(
            id=task_id,
            contextId=resolved_context_id,
            status=TaskStatus(
                state="failed",
                timestamp=datetime.now(UTC),
                message=error_msg
            ),
            artifacts=[error_artifact],  
            history=[error_msg],
            kind="task"
        )
        
        # Push to webhook
        webhook_url = push_config.get("url")

        headers = {"Content-Type": "application/json"}
        _apply_push_auth(headers, push_config)
        
        task_result = task_obj.model_dump(mode="json", exclude_none=True)
        webhook_payload = (
            task_dict_to_v1_response(task_result)
            if v1_format
            else {
                "jsonrpc": "2.0",
                "result": task_result,
                "id": str(uuid.uuid4()),
            }
        )
        
        # Check again right before sending: DNS may have changed since the request
        await validate_push_url(webhook_url)
        logger.info(f"Pushing error result to webhook: {safe_webhook_target(webhook_url)}")
        logger.info(f"Error task state: {task_result.get('status', {}).get('state')}")
        
        # Never follow redirects: a 3xx could point the push at an internal address
        async with httpx.AsyncClient(timeout=30.0, follow_redirects=False) as client:
            response = await client.post(webhook_url, json=webhook_payload, headers=headers)
            response.raise_for_status()
            logger.info(f"Error pushed successfully (status: {response.status_code})")
    
    def _format_analysis_as_text(self, analysis_result, pr_url: str) -> str:
        """Format analysis result as readable text for artifact"""
        lines = []
        
        # Header
        lines.append("# Pull Request Analysis Report")
        lines.append("")
        lines.append(
            f"**PR #{analysis_result.pr_number}**: "
            f"{sanitize_markdown(analysis_result.pr_title, single_line=True)}"
        )
        lines.append(f"**Author**: {sanitize_markdown(analysis_result.author, single_line=True)}")
        lines.append(
            f"**Repository**: {sanitize_markdown(analysis_result.repository, single_line=True)}"
        )
        lines.append(f"**URL**: {sanitize_markdown(pr_url, single_line=True)}")
        lines.append("")

        # Executive Summary
        lines.append("## Executive Summary")
        lines.append("")
        lines.append(sanitize_markdown(analysis_result.executive_summary))
        lines.append("")

        # Risk Assessment
        lines.append("## Risk Assessment")
        lines.append("")
        lines.append(f"**Risk Level**: {analysis_result.risk_level.value.upper()}")
        lines.append(f"**Recommendation**: {analysis_result.approval_recommendation.value.upper()}")
        lines.append(f"**Status**: {analysis_result.status.value.upper()}")
        if analysis_result.incomplete_reasons:
            lines.append("")
            lines.append("**Why the review is not complete**:")
            for reason in analysis_result.incomplete_reasons:
                lines.append(f"- {sanitize_markdown(reason, single_line=True)}")
        lines.append("")

        # Key Concerns
        if analysis_result.key_concerns:
            lines.append("## Key Concerns")
            lines.append("")
            for concern in analysis_result.key_concerns:
                lines.append(f"- {sanitize_markdown(concern, single_line=True)}")
            lines.append("")

        # Statistics
        lines.append("## Statistics")
        lines.append("")
        lines.append(f"- Files changed: {analysis_result.files_changed}")
        lines.append(f"- Lines added: +{analysis_result.lines_added}")
        lines.append(f"- Lines deleted: -{analysis_result.lines_deleted}")
        lines.append("")

        # Security Findings
        if analysis_result.security_findings:
            lines.append(f"## 🔒 Security Findings ({len(analysis_result.security_findings)})")
            lines.append("")
            for i, finding in enumerate(analysis_result.security_findings, 1):
                safe_file = sanitize_markdown(finding.file, single_line=True).replace("`", "'")
                lines.append(f"### {i}. {sanitize_markdown(finding.title, single_line=True)}")
                lines.append(f"**Severity**: {finding.severity.upper()}")
                lines.append(f"**File**: `{safe_file}` (Line {finding.line_number})")
                lines.append("")
                lines.append(f"**Description**: {sanitize_markdown(finding.description)}")
                lines.append("")
                lines.append(f"**Recommendation**: {sanitize_markdown(finding.recommendation)}")
                if finding.cwe_id:
                    lines.append(f"**CWE ID**: {format_cwe_reference(finding.cwe_id)}")
                lines.append("")

        # Performance Findings
        if analysis_result.performance_findings:
            lines.append(f"## ⚡ Performance Findings ({len(analysis_result.performance_findings)})")
            lines.append("")
            for i, finding in enumerate(analysis_result.performance_findings, 1):
                safe_file = sanitize_markdown(finding.file, single_line=True).replace("`", "'")
                lines.append(f"### {i}. {sanitize_markdown(finding.title, single_line=True)}")
                lines.append(f"**Severity**: {finding.severity.upper()}")
                lines.append(f"**File**: `{safe_file}`")
                lines.append("")
                lines.append(f"**Description**: {sanitize_markdown(finding.description)}")
                lines.append("")
                lines.append(f"**Impact**: {sanitize_markdown(finding.impact, single_line=True)}")
                lines.append("")
                lines.append(f"**Recommendation**: {sanitize_markdown(finding.recommendation)}")
                lines.append("")

        # Best Practice Findings
        if analysis_result.best_practice_findings:
            lines.append(f"## 📚 Best Practice Findings ({len(analysis_result.best_practice_findings)})")
            lines.append("")
            for i, finding in enumerate(analysis_result.best_practice_findings, 1):
                lines.append(f"### {i}. {sanitize_markdown(finding.title, single_line=True)}")
                lines.append(
                    f"**Category**: {sanitize_markdown(finding.category, single_line=True)}"
                )
                lines.append(f"**Severity**: {finding.severity.upper()}")
                if finding.file:
                    safe_file = sanitize_markdown(finding.file, single_line=True).replace("`", "'")
                    lines.append(f"**File**: `{safe_file}`")
                lines.append("")
                lines.append(f"**Description**: {sanitize_markdown(finding.description)}")
                lines.append("")
                lines.append(f"**Recommendation**: {sanitize_markdown(finding.recommendation)}")
                lines.append("")
        
        # Footer
        lines.append("---")
        lines.append(f"*Analysis completed at {analysis_result.analyzed_at.strftime('%Y-%m-%d %H:%M:%S UTC')}*")
        lines.append(f"*Powered by {analysis_result.llm_provider} ({analysis_result.llm_model})*")
        if analysis_result.llm_models_by_role:
            by_role = ", ".join(f"{r}={m}" for r, m in analysis_result.llm_models_by_role.items())
            lines.append(f"*Models by role: {by_role}*")
        
        return "\n".join(lines)
    
    async def _analyze_and_return(
        self,
        pr_url: str,
        task_id: str,
        message_id: str,
        message: dict[str, Any]
    ) -> dict[str, Any]:
        """Analyze PR and return result dict"""
        try:
            logger.info(f"Analyzing PR: {pr_url!r:.200}")
            logger.info("About to call analyzer.analyze_pr...")
            
            analysis_result = await self.analyzer.analyze_pr(pr_url)
            logger.info(f"Analysis completed successfully, PR#{analysis_result.pr_number}")
            
            # Format summary
            logger.info("Formatting summary...")
            summary_text = self.formatter.format_short(analysis_result)
            logger.info(f"Summary formatted, length: {len(summary_text)} chars")
            
            resolved_context_id = message.get("contextId") or str(uuid.uuid4())

            # Create response message
            response_msg = A2AMessage(
                messageId=str(uuid.uuid4()),
                role="agent",
                parts=[
                    MessagePart(
                        kind="text",
                        text=summary_text
                    )
                ],
                kind="message",
                taskId=task_id,
                contextId=resolved_context_id,
                timestamp=datetime.now(UTC).isoformat()
            )
            
            # Create artifact with full analysis data as TEXT (not JSON)
            # Format analysis as readable text
            artifact_text = self._format_analysis_as_text(analysis_result, pr_url)
            
            # Truncate artifact text to avoid HTTP 413 (Payload Too Large)
            MAX_ARTIFACT_LENGTH = 50000  # ~50KB for artifact text
            if len(artifact_text) > MAX_ARTIFACT_LENGTH:
                logger.warning(f"Artifact text too long ({len(artifact_text)} chars), truncating to {MAX_ARTIFACT_LENGTH}")
                artifact_text = artifact_text[:MAX_ARTIFACT_LENGTH] + "\n\n...[Analysis truncated due to size limits]"
            
            review_metadata = {
                "analysis_status": analysis_result.status.value,
                "incomplete_reasons": list(analysis_result.incomplete_reasons),
                "approval_recommendation": analysis_result.approval_recommendation.value,
                "risk_level": analysis_result.risk_level.value,
            }

            artifact = A2AArtifact(
                artifactId=str(uuid.uuid4()),
                name=f"PR #{analysis_result.pr_number} Analysis",
                parts=[
                    ArtifactPart(
                        kind="text",
                        text=artifact_text
                    )
                ],
                metadata=review_metadata,
            )
            
            # Create completed task
            task = A2ATask(
                id=task_id,
                contextId=resolved_context_id,
                status=TaskStatus(
                    state="completed",
                    timestamp=datetime.now(UTC).isoformat(),
                    message=response_msg,
                    progress=1.0
                ),
                artifacts=[artifact],
                history=[response_msg],
                kind="task",
                metadata=review_metadata,
            )
            
            # Serialize properly with Pydantic v2 (handles datetime -> ISO string)
            # exclude_none=True removes null fields for cleaner JSON
            result = task.model_dump(mode="json", exclude_none=True)
            
            # Double-check kind field is present
            if "kind" not in result:
                result["kind"] = "task"
            
            logger.info(f"Returning task result: {result.get('id')!r:.100}, state: {result['status']['state']}, kind: {result.get('kind')}")
            
            return result
            
        except Exception as e:
            error_id = new_error_id()
            logger.error(f"Error analyzing PR {pr_url!r:.200} [error_id={error_id}]: {type(e).__name__}")

            # Fixed text per category, chosen by type and HTTP status only (P1-21). The
            # exception text stays in the logs. An uncategorised error keeps the short text.
            category = _error_category(e)
            if category in ("rate_limit", "github"):
                failure_text = _user_message(category, error_id)
            else:
                failure_text = f"Failed to analyze PR. Please try again later. (error id: {error_id})"
            resolved_context_id = message.get("contextId") or str(uuid.uuid4())
            error_msg = A2AMessage(
                messageId=str(uuid.uuid4()),
                role="agent",
                parts=[
                    MessagePart(
                        kind="text",
                        text=failure_text
                    )
                ],
                kind="message",
                taskId=task_id,
                contextId=resolved_context_id,
                timestamp=datetime.now(UTC).isoformat()
            )
            
            task = A2ATask(
                id=task_id,
                contextId=resolved_context_id,
                status=TaskStatus(
                    state="failed",
                    timestamp=datetime.now(UTC).isoformat(),
                    message=error_msg
                ),
                artifacts=[],
                history=[error_msg],
                kind="task"
            )
            
            return task.model_dump(mode="json", exclude_none=True)
    
    async def _process_and_push(
        self,
        pr_url: str,
        task_id: str,
        message_id: str,
        message: dict[str, Any],
        push_config: dict[str, Any],
        *,
        v1_format: bool = False,
    ):
        """Process PR analysis and push result to the push notification webhook (non-blocking mode)"""
        try:
            # Analyze PR
            result_dict = await self._analyze_and_return(pr_url, task_id, message_id, message)
            
            # Serialize properly using Pydantic's model serialization
            # This ensures datetime objects are converted to ISO strings
            
            # Convert any remaining datetime objects to ISO strings
            def serialize_datetime(obj):
                if isinstance(obj, dict):
                    return {k: serialize_datetime(v) for k, v in obj.items()}
                elif isinstance(obj, list):
                    return [serialize_datetime(item) for item in obj]
                elif isinstance(obj, datetime):
                    return obj.isoformat()
                else:
                    return obj
            
            result_serialized = serialize_datetime(result_dict)
            
            # Create a lightweight version for webhook (to avoid 413 payload too large)
            # Only include summary stats, not all findings
            result_lightweight = self._create_lightweight_result(result_serialized)
            
            # Push to webhook
            webhook_url = push_config.get("url")
            
            if not webhook_url:
                logger.error("No webhook URL in pushNotificationConfig")
                return
            
            headers = {
                "Content-Type": "application/json"
            }
            
            # Add authentication if provided
            _apply_push_auth(headers, push_config)
            
            webhook_payload = (
                task_dict_to_v1_response(result_lightweight)
                if v1_format
                else {
                    "jsonrpc": "2.0",
                    "result": result_lightweight,
                    "id": str(uuid.uuid4()),
                }
            )
            
            # Check again right before sending: DNS may have changed since the request
            await validate_push_url(webhook_url)
            logger.info(f"Pushing full task result to webhook: {safe_webhook_target(webhook_url)}")
            logger.info(f"Task state: {result_lightweight.get('status', {}).get('state')}")
            logger.info(
                "Sending A2A v1.0 StreamResponse with complete task result"
                if v1_format
                else "Sending JSON-RPC response with complete task result"
            )
            
            # Use a longer read timeout for push webhooks (they can be slow)
            # Connect: 10s, Read: 60s
            timeout = httpx.Timeout(10.0, read=60.0)
            
            # Never follow redirects: a 3xx could point the push at an internal address
            async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
                try:
                    response = await client.post(
                        webhook_url,
                        json=webhook_payload,
                        headers=headers
                    )
                    response.raise_for_status()
                    logger.info(f"Successfully pushed result to webhook (status: {response.status_code})")
                except httpx.TimeoutException as timeout_err:
                    logger.warning(f"Webhook push timed out after 60s: {type(timeout_err).__name__}")
                    logger.info("Result was prepared successfully but webhook didn't respond in time")
                    # Don't raise - analysis was successful, webhook timeout is not critical
                except httpx.HTTPStatusError as http_err:
                    # Status only: the response body is third-party content and may echo secrets
                    logger.error(f"Webhook returned error status: {http_err.response.status_code}")
                    raise
                
        except Exception as e:
            error_id = new_error_id()
            logger.error(
                f"Error processing and pushing result [error_id={error_id}]: {type(e).__name__}"
            )
            # Try to push the error to the client's webhook
            try:
                await self._push_error(
                    task_id,
                    message_id,
                    message,
                    push_config,
                    e,
                    error_id,
                    v1_format=v1_format,
                )
            except Exception as push_error:
                logger.error(f"Failed to push error to webhook: {type(push_error).__name__}")
    
    def _extract_pr_url(self, interpreted_text: str | None, conversation_history: list[dict[str, Any]]) -> str | None:
        """
        Extract GitHub PR URL from interpreted text or conversation history
        
        Args:
            interpreted_text: Interpreted request text (from parts[0])
            conversation_history: Last 20 messages (from parts[1])
            
        Returns:
            PR URL if found, None otherwise
        """
        # GitHub PR URL patterns. The number must not run into more word characters
        # ("pull/12abc" is not PR 12), matching parse_pr_url (P1-18)
        # P1-20: github.com must not follow a character that could extend a hostname
        # (a word character, "." or "-"), so "evilgithub.com" and "x.github.com" are not
        # matches, while chat formats such as `...`, *...*, "PR:..." and "> ..." still
        # are. The right side matches parse_pr_url: 1-10 ASCII digits that are not
        # followed by a word character (letters, "_", any digit incl. non-ASCII) or "-".
        left = r'(?<![\w.\-])'
        tail = r'github\.com/[^/\s]+/[^/\s]+/pull/(?!0+(?![0-9]))[0-9]{1,10}(?![\w\-])'
        url_patterns = [
            r'https?://' + tail,
            left + tail,
        ]
        
        # P1-21: always return https://github.com/..., whatever scheme and host case the
        # text had ("http://", "GitHub.com", "HTTPS://GITHUB.COM"), so the result is
        # accepted by parse_pr_url. Owner and repo keep their case. P1-22: the "/pull/"
        # segment is lowercased too ("/PULL/1", "/Pull/1"), since the search is case
        # insensitive but parse_pr_url is not.
        def normalize(url: str) -> str:
            url = re.sub(r'^(?:https?://)?github\.com/', 'https://github.com/', url, flags=re.IGNORECASE)
            return re.sub(r'^(https://github\.com/[^/]+/[^/]+)/pull/', r'\1/pull/', url, flags=re.IGNORECASE)

        # First check interpreted text
        if interpreted_text:
            for pattern in url_patterns:
                match = re.search(pattern, interpreted_text, re.IGNORECASE)
                if match:
                    url = normalize(match.group(0))
                    logger.info(f"Found PR URL in interpreted text: {url!r:.200}")
                    return url

        # Then check conversation history (most recent first)
        for msg in reversed(conversation_history):
            if isinstance(msg, dict):
                text = msg.get("text", "")
                if not isinstance(text, str):
                    continue
                for pattern in url_patterns:
                    match = re.search(pattern, text, re.IGNORECASE)
                    if match:
                        url = normalize(match.group(0))
                        logger.info(f"Found PR URL in conversation history: {url!r:.200}")
                        return url
        
        return None
    
    def _create_lightweight_result(self, full_result: dict[str, Any]) -> dict[str, Any]:
        """
        Create a lightweight version of the result for webhook push
        to avoid HTTP 413 (payload too large) errors.
        
        Only includes:
        - Message text (summary)
        - High-level stats (counts, not full findings)
        - Critical/high severity issues only
        
        Args:
            full_result: Complete analysis result with all findings
            
        Returns:
            Lightweight result suitable for webhook push
        """
        lightweight = {
            "id": full_result["id"],
            "contextId": full_result["contextId"],
            "status": full_result["status"],
            "kind": full_result["kind"],
            "history": full_result["history"],
        }

        if full_result.get("metadata"):
            lightweight["metadata"] = full_result["metadata"]

        # For text artifacts, just include them as-is (they're already optimized)
        if full_result.get("artifacts"):
            lightweight["artifacts"] = full_result["artifacts"]
        
        return lightweight
    
    async def _create_input_required_response(
        self,
        task_id: str,
        message_id: str,
        prompt: str,
        context_id: str | None = None,
    ) -> dict[str, Any]:
        """
        Create an input-required response to ask user for more info
        
        Args:
            task_id: Task ID
            message_id: Original message ID
            prompt: Question to ask the user
            context_id: Optional conversation context ID to preserve
            
        Returns:
            A2A Task with input-required status
        """
        resolved_context_id = context_id or str(uuid.uuid4())
        response_msg = A2AMessage(
            messageId=str(uuid.uuid4()),
            role="agent",
            parts=[
                MessagePart(
                    kind="text",
                    text=prompt
                )
            ],
            kind="message",
            taskId=task_id,
            contextId=resolved_context_id,
            timestamp=datetime.now(UTC).isoformat()
        )
        
        task = A2ATask(
            id=task_id,
            contextId=resolved_context_id,
            status=TaskStatus(
                state="input-required",
                timestamp=datetime.now(UTC).isoformat(),
                message=response_msg
            ),
            artifacts=[],
            history=[response_msg],
            kind="task"
        )
        
        return task.model_dump(mode="json", exclude_none=True)
