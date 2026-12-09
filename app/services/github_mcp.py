# app/services/github_mcp.py

"""GitHub Service

Direct GitHub API integration using PyGithub for fetching PR data, diffs, and files.
Uses async context manager pattern for proper resource management.
"""

import asyncio
import logging
import os
import re
import threading
from collections.abc import Mapping, Sequence
from functools import partial
from typing import Any

from github import Auth, Github, GithubException
from github.GithubRetry import GithubRetry

from app.core.config import settings
from app.core.errors import new_error_id, pr_ref
from app.core.exceptions import GitHubMCPError
from app.models.github import PullRequest, PullRequestDiff, PullRequestFile

logger = logging.getLogger(__name__)

# Socket timeout, retry budget and rate-limit wait cap for PyGithub (P1-18). An executor
# thread cannot be killed, so when a review times out the call already running keeps
# going until it returns. These bound that call:
# - GITHUB_REQUEST_TIMEOUT applies per socket operation (connect or read), not per call;
#   15 s is also PyGithub's default, kept here so the value is explicit.
# - failed requests are retried at most GITHUB_RETRY_TOTAL times (PyGithub's default is 10).
# - a rate-limit backoff longer than GITHUB_RATE_LIMIT_MAX_WAIT raises instead of sleeping.
#   Without the cap, GithubRetry sleeps until X-RateLimit-Reset (up to an hour). Secondary
#   limits ask for 60 s, so with a 30 s cap they raise at once.
GITHUB_REQUEST_TIMEOUT = 15
GITHUB_RETRY_TOTAL = 3
GITHUB_RATE_LIMIT_MAX_WAIT = 30


class GitHubMCPService:
    """GitHub API Integration Service"""
    
    def __init__(self):
        self.token = settings.GITHUB_TOKEN
        self._client: Github | None = None
        self._closed = False
    
    async def __aenter__(self):
        """Context manager entry - initializes GitHub client"""
        try:
            logger.info("Creating GitHub client with token...")
            # Presence only: the token length narrows a brute-force search
            logger.info(f"Token present: {bool(self.token)}")
            
            self._client = Github(
                auth=Auth.Token(self.token),
                timeout=GITHUB_REQUEST_TIMEOUT,
                retry=GithubRetry(
                    total=GITHUB_RETRY_TOTAL, max_rate_limit_wait=GITHUB_RATE_LIMIT_MAX_WAIT
                ),
            )
            logger.info("GitHub client object created, testing connection...")
            
            # Test the connection - run blocking call in thread pool WITH TIMEOUT
            loop = asyncio.get_event_loop()
            
            # Add timeout to prevent hanging on slow networks (e.g., Leapcell)
            # Skip connection test if SKIP_GITHUB_CONNECTION_TEST env var is set
            skip_test = os.getenv("SKIP_GITHUB_CONNECTION_TEST", "false").lower() == "true"
            
            if skip_test:
                logger.info("⚡ Skipping GitHub connection test (SKIP_GITHUB_CONNECTION_TEST=true)")
                logger.info("✅ GitHub API client initialized (connection not tested)")
                return self
            
            try:
                user = await asyncio.wait_for(
                    loop.run_in_executor(None, self._client.get_user),
                    timeout=10.0  # 10 second timeout for connection test
                )
                login = await asyncio.wait_for(
                    loop.run_in_executor(None, lambda: user.login),
                    timeout=5.0  # 5 second timeout for getting login
                )
                
                logger.info(f"✅ GitHub API client initialized successfully (user: {login})")
            except TimeoutError:
                logger.error("⏱️ GitHub connection test timed out after 15s")
                logger.warning("💡 Tip: Set SKIP_GITHUB_CONNECTION_TEST=true to skip this check on slow networks")
                raise GitHubMCPError("GitHub API connection timed out - network may be slow or blocked") from None
            
            return self
        except GithubException as e:
            # str(e) includes the GitHub response body; keep the status only (P1-06 S1)
            logger.error(f"GitHub API error: status={e.status}")
            raise GitHubMCPError(
                f"GitHub API initialization failed (status={e.status})"
            ) from None
        except GitHubMCPError:
            raise  # Re-raise our custom errors
        except Exception as e:
            error_id = new_error_id()
            logger.error(
                f"Failed to initialize GitHub client [error_id={error_id}]: {type(e).__name__}"
            )
            raise GitHubMCPError(
                f"GitHub API initialization failed ({type(e).__name__}, error id: {error_id})"
            ) from None
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit - cleanup"""
        self._closed = True
        if self._client:
            try:
                self._client.close()
                logger.info("GitHub client closed successfully")
            except Exception as e:
                logger.warning(f"Error closing GitHub client: {type(e).__name__}")
    
    def parse_pr_url(self, pr_url: str) -> tuple[str, str, int]:
        """
        Parse GitHub PR URL into owner, repo, pr_number
        
        Args:
            pr_url: Full PR URL (e.g., https://github.com/owner/repo/pull/123)
        
        Returns:
            Tuple of (owner, repo, pr_number)
        
        Raises:
            GitHubMCPError: If URL format is invalid
        """
        # [0-9], not \d: \d also matches non-ASCII digits (P1-15). The number must end
        # at the end of the string, "/", "?" or "#", so "pull/12abc" is rejected (P1-18).
        # Capped at 10 digits: a longer number is not a real PR, and int() on thousands
        # of digits raises ValueError (P1-20)
        pattern = r"https://github\.com/([^/]+)/([^/]+)/pull/([0-9]{1,10})(?=\Z|[/?#])"
        match = re.match(pattern, pr_url)
        
        if not match:
            raise GitHubMCPError(f"Invalid GitHub PR URL format: {pr_url}")
        
        owner, repo, pr_number = match.groups()
        # GitHub numbers PRs from 1 (P1-21)
        if int(pr_number) == 0:
            raise GitHubMCPError(f"Invalid GitHub PR URL format: {pr_url}")
        return owner, repo, int(pr_number)
    
    async def _run_sync(self, func, *args, **kwargs):
        """
        Run a synchronous function in a thread pool to avoid blocking the event loop
        
        Args:
            func: Synchronous function to run
            *args, **kwargs: Arguments to pass to the function
        
        Returns:
            Result of the function
        """
        if self._closed:
            raise GitHubMCPError("GitHub client is closed")
        loop = asyncio.get_running_loop()
        stop = threading.Event()
        call = partial(func, *args, **kwargs) if (args or kwargs) else func

        def guarded():
            # A call queued behind a busy pool may start only after the caller gave up
            # (timeout or cancel). Skip it so no new GitHub request is made.
            if stop.is_set():
                return None
            return call()

        # Known limit (P1-18): a call that has already started cannot be stopped. It runs
        # until it returns, bounded by the socket timeout, a small retry budget and the
        # rate-limit wait cap (see GITHUB_RATE_LIMIT_MAX_WAIT). Its result is discarded.
        try:
            return await loop.run_in_executor(None, guarded)
        except asyncio.CancelledError:
            stop.set()
            raise

    async def post_pr_comment(self, owner: str, repo: str, pr_number: int, body: str) -> None:
        """
        Post one comment on a pull request (PR comments are issue comments)

        Raises:
            GitHubMCPError: If posting fails. The message never includes the token.
        """
        if not self._client:
            raise GitHubMCPError("GitHub client not initialized. Use context manager.")

        try:
            repository = await self._run_sync(self._client.get_repo, f"{owner}/{repo}")
            issue = await self._run_sync(repository.get_issue, pr_number)
            await self._run_sync(issue.create_comment, body)
            logger.info(f"Posted comment on {pr_ref(owner, repo)}#{pr_number}")
        except GithubException as e:
            logger.error(f"Failed to post comment on {pr_ref(owner, repo)}#{pr_number}: status={e.status}")
            raise GitHubMCPError(f"Failed to post PR comment (status {e.status})") from None
        except Exception as e:
            logger.error(f"Failed to post comment on {pr_ref(owner, repo)}#{pr_number}: {type(e).__name__}")
            raise GitHubMCPError(f"Failed to post PR comment: {type(e).__name__}") from None

    async def post_pr_review(
        self,
        owner: str,
        repo: str,
        pr_number: int,
        *,
        body: str,
        event: str = "COMMENT",
        comments: Sequence[Mapping[str, Any]] = (),
        commit_sha: str | None = None,
        fallback_body: str | None = None,
    ) -> dict[str, Any]:
        """Post a Pull Request review with optional line-anchored inline comments.

        Falls back from `APPROVE`/`REQUEST_CHANGES` to `COMMENT` on 403/422 (for
        example, GitHub Actions tokens or self-authored PRs) and falls back to a
        body-only `COMMENT` review if GitHub rejects inline positions with 422.
        """
        if not self._client:
            raise GitHubMCPError("GitHub client not initialized. Use context manager.")
        if event not in {"COMMENT", "APPROVE", "REQUEST_CHANGES"}:
            raise ValueError(f"Invalid GitHub review event: {event!r}")

        comment_list = [dict(c) for c in comments]

        try:
            repository = await self._run_sync(self._client.get_repo, f"{owner}/{repo}")
            pr = await self._run_sync(repository.get_pull, pr_number)

            commit_obj: Any = None
            if commit_sha:
                try:
                    commit_obj = await self._run_sync(repository.get_commit, commit_sha)
                except GithubException as e:
                    if e.status in (404, 422):
                        logger.warning(
                            f"Could not resolve commit SHA for {pr_ref(owner, repo)}#{pr_number}: "
                            f"status={e.status}"
                        )
                    else:
                        raise

            def _create(
                review_body: str,
                review_event: str,
                review_comments: list[dict[str, Any]],
                use_commit: bool,
            ) -> Any:
                kwargs: dict[str, Any] = {
                    "body": review_body,
                    "event": review_event,
                    "comments": review_comments,
                }
                if use_commit and commit_obj is not None:
                    kwargs["commit"] = commit_obj
                return pr.create_review(**kwargs)

            final_event = event
            final_comments = comment_list
            fallback_used = False

            try:
                review = await self._run_sync(
                    _create, body, event, comment_list, commit_obj is not None
                )
            except GithubException as e:
                if comment_list:
                    if e.status in (403, 422) and event != "COMMENT":
                        logger.warning(
                            f"PR review event {event} rejected for {pr_ref(owner, repo)}#{pr_number} "
                            f"(status={e.status}); retrying as COMMENT"
                        )
                        final_event = "COMMENT"
                        try:
                            review = await self._run_sync(
                                _create, body, "COMMENT", comment_list, commit_obj is not None
                            )
                        except GithubException as e2:
                            if e2.status == 422:
                                logger.warning(
                                    f"Inline PR review comments rejected for "
                                    f"{pr_ref(owner, repo)}#{pr_number} (status=422); "
                                    f"retrying without inline comments as {event}"
                                )
                                final_comments = []
                                fallback_used = True
                                final_event = event
                                try:
                                    review = await self._run_sync(
                                        _create, fallback_body or body, event, [], False
                                    )
                                except GithubException as e3:
                                    if e3.status in (403, 422):
                                        logger.warning(
                                            f"PR review event {event} rejected on body-only "
                                            f"fallback for {pr_ref(owner, repo)}#{pr_number} "
                                            f"(status={e3.status}); retrying as COMMENT"
                                        )
                                        final_event = "COMMENT"
                                        review = await self._run_sync(
                                            _create, fallback_body or body, "COMMENT", [], False
                                        )
                                    else:
                                        raise
                            else:
                                raise
                    elif e.status == 422:
                        logger.warning(
                            f"Inline PR review comments rejected for "
                            f"{pr_ref(owner, repo)}#{pr_number} (status=422); "
                            "retrying without inline comments"
                        )
                        final_event = "COMMENT"
                        final_comments = []
                        fallback_used = True
                        review = await self._run_sync(
                            _create, fallback_body or body, "COMMENT", [], False
                        )
                    else:
                        raise
                elif e.status == 422 and commit_obj is not None:
                    logger.warning(
                        f"PR review commit pin rejected for {pr_ref(owner, repo)}#{pr_number} "
                        "(status=422); retrying without commit pin"
                    )
                    try:
                        review = await self._run_sync(_create, body, event, [], False)
                    except GithubException as e2:
                        if e2.status in (403, 422) and event != "COMMENT":
                            logger.warning(
                                f"PR review event {event} rejected for "
                                f"{pr_ref(owner, repo)}#{pr_number} (status={e2.status}); "
                                "retrying as COMMENT"
                            )
                            final_event = "COMMENT"
                            review = await self._run_sync(_create, body, "COMMENT", [], False)
                        else:
                            raise
                elif e.status in (403, 422) and event != "COMMENT":
                    logger.warning(
                        f"PR review event {event} rejected for {pr_ref(owner, repo)}#{pr_number} "
                        f"(status={e.status}); retrying as COMMENT"
                    )
                    final_event = "COMMENT"
                    review = await self._run_sync(_create, body, "COMMENT", [], False)
                else:
                    raise

            logger.info(
                f"Posted PR review on {pr_ref(owner, repo)}#{pr_number}: "
                f"event={final_event}, inline_comments={len(final_comments)}, "
                f"fallback_used={fallback_used}"
            )
            return {
                "id": getattr(review, "id", None),
                "event": final_event,
                "inline_comments_posted": len(final_comments),
                "fallback_used": fallback_used,
            }
        except GithubException as e:
            logger.error(
                f"Failed to post PR review on {pr_ref(owner, repo)}#{pr_number}: status={e.status}"
            )
            raise GitHubMCPError(f"Failed to post PR review (status {e.status})") from None
        except Exception as e:
            error_id = new_error_id()
            logger.error(
                f"Failed to post PR review on {pr_ref(owner, repo)}#{pr_number} "
                f"[error_id={error_id}]: {type(e).__name__}"
            )
            raise GitHubMCPError(
                f"Failed to post PR review ({type(e).__name__}, error id: {error_id})"
            ) from None

    @staticmethod
    def _extract_pull_request_model(pr: Any) -> PullRequest:
        """Convert a PyGithub PullRequest into our PullRequest model (call inside _run_sync)."""
        from app.models.github import GitHubUser

        return PullRequest(
            id=pr.id,
            number=pr.number,
            title=pr.title,
            body=pr.body or "",
            state=pr.state,
            user=GitHubUser(
                login=pr.user.login,
                id=pr.user.id,
                avatar_url=pr.user.avatar_url,
                html_url=pr.user.html_url,
                type=pr.user.type,
                site_admin=pr.user.site_admin,
            ),
            created_at=pr.created_at,
            updated_at=pr.updated_at,
            merged_at=pr.merged_at,
            closed_at=pr.closed_at,
            html_url=pr.html_url,
            diff_url=pr.diff_url,
            patch_url=pr.patch_url,
            head={
                "ref": pr.head.ref,
                "sha": pr.head.sha,
                "label": pr.head.label,
                "repo": pr.head.repo.full_name if pr.head.repo else None,
            },
            base={
                "ref": pr.base.ref,
                "sha": pr.base.sha,
                "label": pr.base.label,
                "repo": pr.base.repo.full_name if pr.base.repo else None,
            },
            additions=pr.additions,
            deletions=pr.deletions,
            changed_files=pr.changed_files,
            commits=pr.commits,
            mergeable=pr.mergeable,
            mergeable_state=pr.mergeable_state,
            merged=pr.merged,
            draft=pr.draft,
        )

    @staticmethod
    def _extract_files_and_diff(raw_files: list[Any]) -> tuple[list[PullRequestFile], str]:
        """Build PullRequestFile models and the unified diff from one PyGithub file list."""
        pr_files: list[PullRequestFile] = []
        diff_parts: list[str] = []

        for file in raw_files:
            patch = file.patch or ""
            pr_files.append(
                PullRequestFile(
                    filename=file.filename,
                    status=file.status,
                    additions=file.additions,
                    deletions=file.deletions,
                    changes=file.changes,
                    patch=patch,
                )
            )
            if file.patch:
                prev = getattr(file, "previous_filename", None) or file.filename
                is_added = file.status == "added"
                is_removed = file.status in ("removed", "deleted")
                diff_parts.append(f"diff --git a/{prev} b/{file.filename}")
                if is_added:
                    diff_parts.append("new file mode 100644")
                elif is_removed:
                    diff_parts.append("deleted file mode 100644")
                elif prev != file.filename:
                    diff_parts.append(f"rename from {prev}")
                    diff_parts.append(f"rename to {file.filename}")
                diff_parts.append("--- /dev/null" if is_added else f"--- a/{prev}")
                diff_parts.append("+++ /dev/null" if is_removed else f"+++ b/{file.filename}")
                diff_parts.append(file.patch)

        return pr_files, "\n".join(diff_parts)

    async def get_pull_request(
        self, 
        owner: str, 
        repo: str, 
        pr_number: int
    ) -> PullRequest:
        """
        Fetch PR details using GitHub API
        
        Args:
            owner: Repository owner
            repo: Repository name
            pr_number: PR number
        
        Returns:
            PullRequest model
        
        Raises:
            GitHubMCPError: If fetching fails
        """
        if not self._client:
            raise GitHubMCPError("GitHub client not initialized. Use context manager.")
        
        try:
            logger.info(f"Fetching PR {pr_ref(owner, repo)}#{pr_number}")
            
            # Run blocking GitHub API calls in thread pool
            repository = await self._run_sync(self._client.get_repo, f"{owner}/{repo}")
            pr = await self._run_sync(repository.get_pull, pr_number)
            
            return await self._run_sync(self._extract_pull_request_model, pr)
        except GithubException as e:
            # Status only: str(e) carries the GitHub response body (P1-17)
            logger.error(f"Failed to fetch PR {pr_ref(owner, repo)}#{pr_number}: status={e.status}")
            raise GitHubMCPError(f"Failed to fetch PR (status {e.status})") from None
        except Exception as e:
            error_id = new_error_id()
            logger.error(f"Failed to fetch PR {pr_ref(owner, repo)}#{pr_number} [error_id={error_id}]: {type(e).__name__}")
            raise GitHubMCPError(f"Failed to fetch PR (error id: {error_id})") from None
    
    async def get_pr_diff(
        self, 
        owner: str, 
        repo: str, 
        pr_number: int
    ) -> str:
        """
        Fetch PR diff using GitHub API
        
        Args:
            owner: Repository owner
            repo: Repository name
            pr_number: PR number
        
        Returns:
            Diff content as string
        """
        if not self._client:
            raise GitHubMCPError("GitHub client not initialized. Use context manager.")
        
        try:
            logger.info(f"Fetching diff for PR {pr_ref(owner, repo)}#{pr_number}")
            
            # Run blocking calls in thread pool
            repository = await self._run_sync(self._client.get_repo, f"{owner}/{repo}")
            pr = await self._run_sync(repository.get_pull, pr_number)
            
            # Get diff by fetching files and aggregating patches
            raw_files = await self._run_sync(lambda: list(pr.get_files()))
            _, diff = self._extract_files_and_diff(raw_files)
            logger.info(f"Fetched diff ({len(diff)} chars) for PR {pr_ref(owner, repo)}#{pr_number}")
            return diff
        except GithubException as e:
            # Status only: str(e) carries the GitHub response body (P1-17)
            logger.error(f"Failed to fetch PR diff: status={e.status}")
            raise GitHubMCPError(f"Failed to fetch PR diff (status {e.status})") from None
        except Exception as e:
            error_id = new_error_id()
            logger.error(f"Failed to fetch PR diff [error_id={error_id}]: {type(e).__name__}")
            raise GitHubMCPError(f"Failed to fetch PR diff (error id: {error_id})") from None
    
    async def list_pr_files(
        self, 
        owner: str, 
        repo: str, 
        pr_number: int
    ) -> list[PullRequestFile]:
        """
        List changed files in PR using GitHub API
        
        Args:
            owner: Repository owner
            repo: Repository name
            pr_number: PR number
        
        Returns:
            List of PullRequestFile models
        """
        if not self._client:
            raise GitHubMCPError("GitHub client not initialized. Use context manager.")
        
        try:
            logger.info(f"Fetching files for PR {pr_ref(owner, repo)}#{pr_number}")
            
            # Run blocking calls in thread pool
            repository = await self._run_sync(self._client.get_repo, f"{owner}/{repo}")
            pr = await self._run_sync(repository.get_pull, pr_number)
            raw_files = await self._run_sync(lambda: list(pr.get_files()))
            pr_files, _ = self._extract_files_and_diff(raw_files)
            
            logger.info(f"Fetched {len(pr_files)} files for PR {pr_ref(owner, repo)}#{pr_number}")
            return pr_files
        except GithubException as e:
            # Status only: str(e) carries the GitHub response body (P1-17)
            logger.error(f"Failed to fetch PR files: status={e.status}")
            raise GitHubMCPError(f"Failed to fetch PR files (status {e.status})") from None
        except Exception as e:
            error_id = new_error_id()
            logger.error(f"Failed to fetch PR files [error_id={error_id}]: {type(e).__name__}")
            raise GitHubMCPError(f"Failed to fetch PR files (error id: {error_id})") from None
    
    async def get_pr_reviews(
        self, 
        owner: str, 
        repo: str, 
        pr_number: int
    ) -> list[dict[str, Any]]:
        """
        Get PR reviews using GitHub API
        
        Args:
            owner: Repository owner
            repo: Repository name
            pr_number: PR number
        
        Returns:
            List of review data
        """
        if not self._client:
            raise GitHubMCPError("GitHub client not initialized. Use context manager.")
        
        try:
            logger.info(f"Fetching reviews for PR {pr_ref(owner, repo)}#{pr_number}")
            repository = self._client.get_repo(f"{owner}/{repo}")
            pr = repository.get_pull(pr_number)
            
            reviews = []
            for review in pr.get_reviews():
                reviews.append({
                    "id": review.id,
                    "user": review.user.login if review.user else None,
                    "state": review.state,
                    "body": review.body or "",
                    "submitted_at": review.submitted_at.isoformat() if review.submitted_at else None
                })
            
            logger.info(f"Fetched {len(reviews)} reviews for PR {pr_ref(owner, repo)}#{pr_number}")
            return reviews
        except GithubException as e:
            logger.warning(f"Failed to fetch PR reviews: status={e.status}")
            return []  # Reviews are optional
        except Exception as e:
            logger.warning(f"Failed to fetch PR reviews: {type(e).__name__}")
            return []  # Reviews are optional
    
    @staticmethod
    def _validate_file_path(path: str) -> str:
        """Validate a repository-relative path and reject traversal or control chars."""
        if not isinstance(path, str):
            raise GitHubMCPError("Invalid file path")
        if "\x00" in path or any(ord(ch) < 32 or ch == "\x7f" for ch in path):
            raise GitHubMCPError("Invalid file path")
        cleaned = path.strip()
        if not cleaned or cleaned.startswith(("/", "\\")):
            raise GitHubMCPError("Invalid file path")
        segments = re.split(r"[/\\]", cleaned)
        if ".." in segments or "." in segments or any(seg == "" for seg in segments):
            raise GitHubMCPError("Invalid file path")
        return "/".join(segments)

    async def get_file_content(
        self,
        owner: str,
        repo: str,
        path: str,
        ref: str | None = None,
    ) -> str:
        """
        Get file content using GitHub API without blocking the event loop.

        Args:
            owner: Repository owner
            repo: Repository name
            path: Repository-relative file path
            ref: Git ref (branch, tag, commit SHA)

        Returns:
            File content as string (empty string for directories or missing content)
        """
        if not self._client:
            raise GitHubMCPError("GitHub client not initialized. Use context manager.")

        clean_path = self._validate_file_path(path)

        try:
            logger.debug(
                f"Fetching file content: {pr_ref(owner, repo)} {clean_path!r:.200} "
                f"(ref={ref!r:.100})"
            )
            repository = await self._run_sync(self._client.get_repo, f"{owner}/{repo}")

            if ref:
                contents = await self._run_sync(repository.get_contents, clean_path, ref=ref)
            else:
                contents = await self._run_sync(repository.get_contents, clean_path)

            if contents is None or isinstance(contents, list):
                return ""
            if getattr(contents, "type", None) == "dir":
                return ""

            try:
                raw = getattr(contents, "decoded_content", None)
            except (AssertionError, ValueError):
                return ""
            if raw is None:
                return ""
            if isinstance(raw, bytes):
                return raw.decode("utf-8", errors="replace")
            if isinstance(raw, str):
                return raw
            return ""
        except GithubException as e:
            # Status only: str(e) carries the GitHub response body (P1-17)
            logger.error(f"Failed to fetch file content: status={e.status}")
            raise GitHubMCPError(f"Failed to fetch file content (status {e.status})") from None
        except GitHubMCPError:
            raise
        except Exception as e:
            error_id = new_error_id()
            logger.error(
                f"Failed to fetch file content [error_id={error_id}]: {type(e).__name__}"
            )
            raise GitHubMCPError(f"Failed to fetch file content (error id: {error_id})") from None
    
    async def get_pr_with_diff(
        self,
        owner: str,
        repo: str,
        pr_number: int
    ) -> tuple[PullRequest, PullRequestDiff]:
        """
        Fetch both PR details, changed files, and diff in a single GitHub fetch (P2-04).
        
        Args:
            owner: Repository owner
            repo: Repository name
            pr_number: PR number
        
        Returns:
            Tuple of (PullRequest, PullRequestDiff)
        """
        if not self._client:
            raise GitHubMCPError("GitHub client not initialized. Use context manager.")

        try:
            logger.info(f"Fetching PR, files, and diff for {pr_ref(owner, repo)}#{pr_number}")
            repository = await self._run_sync(self._client.get_repo, f"{owner}/{repo}")
            raw_pr = await self._run_sync(repository.get_pull, pr_number)
            pr = await self._run_sync(self._extract_pull_request_model, raw_pr)
            raw_files = await self._run_sync(lambda: list(raw_pr.get_files()))
            files, diff_content = self._extract_files_and_diff(raw_files)

            diff = PullRequestDiff(
                pr_number=pr_number,
                total_additions=pr.additions,
                total_deletions=pr.deletions,
                total_changes=pr.additions + pr.deletions,
                files=files,
                raw_diff=diff_content,
            )
            return pr, diff
        except GithubException as e:
            # Status only: str(e) carries the GitHub response body (P1-17)
            logger.error(f"Failed to fetch PR {pr_ref(owner, repo)}#{pr_number}: status={e.status}")
            raise GitHubMCPError(f"Failed to fetch PR (status {e.status})") from None
        except Exception as e:
            error_id = new_error_id()
            logger.error(
                f"Failed to fetch PR {pr_ref(owner, repo)}#{pr_number} "
                f"[error_id={error_id}]: {type(e).__name__}"
            )
            raise GitHubMCPError(f"Failed to fetch PR (error id: {error_id})") from None
