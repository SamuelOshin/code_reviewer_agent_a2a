# app/utils/formatters.py

"""Output Formatters

Format code analysis results for different outputs including
A2A messages, GitHub comments, and terminal display.
"""

import logging

from app.models.analysis import (
    AnalysisStatus,
    ApprovalRecommendation,
    BestPracticeIssue,
    CodeAnalysisResult,
    PerformanceIssue,
    RiskLevel,
    SecurityIssue,
    Severity,
)
from app.utils.markdown import (
    format_cwe_reference,
    sanitize_code_snippet,
    sanitize_markdown,
)

logger = logging.getLogger(__name__)


class SummaryFormatter:
    """Format code analysis summaries for various platforms"""
    
    # Emoji mapping for visual indicators
    SEVERITY_EMOJI = {
        Severity.CRITICAL: "🚨",
        Severity.HIGH: "⚠️",
        Severity.MEDIUM: "⚡",
        Severity.LOW: "ℹ️",
        Severity.INFO: "💡"
    }
    
    RISK_EMOJI = {
        RiskLevel.CRITICAL: "🔴",
        RiskLevel.HIGH: "🟠",
        RiskLevel.MEDIUM: "🟡",
        RiskLevel.LOW: "🟢",
        RiskLevel.MINIMAL: "✅"
    }
    
    APPROVAL_EMOJI = {
        ApprovalRecommendation.APPROVE: "✅",
        ApprovalRecommendation.APPROVE_WITH_SUGGESTIONS: "👍",
        ApprovalRecommendation.REQUEST_CHANGES: "🔄",
        ApprovalRecommendation.REJECT: "❌",
        ApprovalRecommendation.INCOMPLETE: "⏸️",
    }
    
    @classmethod
    def format_short(cls, analysis: CodeAnalysisResult) -> str:
        """
        Format analysis result as SHORT markdown for A2A messages
        Keep it concise: A2A clients may truncate long messages.
        
        Args:
            analysis: Complete code analysis result
            
        Returns:
            Short formatted markdown string (<2000 chars)
        """
        sections = []
        
        # Header with PR info
        complete = analysis.status == AnalysisStatus.COMPLETE
        if complete:
            sections.append(f"# ✅ Code Review Complete - PR #{analysis.pr_number}")
        else:
            sections.append(
                f"# ⏸️ Code Review {analysis.status.value.title()} - PR #{analysis.pr_number}"
            )
        sections.append("")
        sections.append(
            f"**{sanitize_markdown(analysis.pr_title, single_line=True)}** "
            f"by @{sanitize_markdown(analysis.author, single_line=True)}"
        )
        sections.append("")

        # Risk & Recommendation - THE MOST IMPORTANT PART
        risk_emoji = cls.RISK_EMOJI.get(analysis.risk_level, "❔")
        approval_emoji = cls.APPROVAL_EMOJI.get(analysis.approval_recommendation, "❔")
        sections.append(f"## {risk_emoji} Risk: **{analysis.risk_level.value.upper()}** | {approval_emoji} {analysis.approval_recommendation.value.replace('_', ' ').title()}")
        sections.append("")

        # Fail closed (P1-06): say plainly what did not run. The reasons hold no
        # model output or PR code, so they are safe to post.
        if not complete:
            sections.append(
                "> **This review is not complete and is not an approval.** "
                "A human must review this PR."
            )
            for reason in analysis.incomplete_reasons:
                sections.append(f"> - {sanitize_markdown(reason, single_line=True)}")
            sections.append("")
        
        # Quick Stats
        total_issues = len(analysis.security_findings) + len(analysis.performance_findings) + len(analysis.best_practice_findings)
        sections.append(f"📊 **{analysis.files_changed} files** changed (+{analysis.lines_added}/-{analysis.lines_deleted}) • **{total_issues} issues** found")
        sections.append("")
        
        # Issue Breakdown (counts only)
        if analysis.security_findings or analysis.performance_findings or analysis.best_practice_findings:
            sections.append("### Issues Found:")
            if analysis.security_findings:
                sections.append(f"🔒 **{len(analysis.security_findings)} Security** issues")
            if analysis.performance_findings:
                sections.append(f"⚡ **{len(analysis.performance_findings)} Performance** issues")
            if analysis.best_practice_findings:
                sections.append(f"📐 **{len(analysis.best_practice_findings)} Best Practice** violations")
            sections.append("")
        
        # Top 3 Concerns ONLY
        if analysis.key_concerns:
            sections.append("### 💡 Top Concerns:")
            for i, concern in enumerate(analysis.key_concerns[:3], 1):
                sections.append(f"{i}. {sanitize_markdown(concern, single_line=True)}")
            sections.append("")
        
        # Footer - keep it minimal
        sections.append(f"*Analysis: {analysis.analysis_duration_seconds:.1f}s*")
        
        return "\n".join(sections)
    
    @classmethod
    def _format_security_issues(cls, issues: list[SecurityIssue]) -> str:
        """Format security issues as markdown list"""
        lines = []
        
        # Group by severity
        by_severity: dict[Severity, list[SecurityIssue]] = {}
        for issue in issues:
            severity = issue.severity
            if severity not in by_severity:
                by_severity[severity] = []
            by_severity[severity].append(issue)
        
        # Format by severity (critical first)
        for severity in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]:
            if severity in by_severity:
                emoji = cls.SEVERITY_EMOJI.get(severity, "•")
                lines.append(f"\n### {emoji} {severity.value.upper()} ({len(by_severity[severity])} issues)")
                
                for issue in by_severity[severity][:3]:  # Top 3 per severity
                    safe_file = sanitize_markdown(issue.file, single_line=True).replace("`", "'")
                    lines.append(f"\n**{sanitize_markdown(issue.title, single_line=True)}**")
                    lines.append(f"- File: `{safe_file}:{issue.line_number or '?'}`")
                    lines.append(f"- {sanitize_markdown(issue.description)}")
                    if issue.code_snippet:
                        lines.append(f"```\n{sanitize_code_snippet(issue.code_snippet)}\n```")
                    lines.append(f"- 💡 {sanitize_markdown(issue.recommendation)}")
                    if issue.cwe_id:
                        lines.append(f"- 🔗 {format_cwe_reference(issue.cwe_id)}")
                
                if len(by_severity[severity]) > 3:
                    lines.append(f"\n*...and {len(by_severity[severity]) - 3} more {severity.value} issues*")
        
        return "\n".join(lines)
    
    @classmethod
    def _format_performance_issues(cls, issues: list[PerformanceIssue]) -> str:
        """Format performance issues as markdown list"""
        lines = []
        
        # Group by impact
        by_impact: dict[str, list[PerformanceIssue]] = {"HIGH": [], "MEDIUM": [], "LOW": []}
        for issue in issues:
            impact = issue.impact.upper()
            if impact in by_impact:
                by_impact[impact].append(issue)
        
        # Format by impact
        for impact in ["HIGH", "MEDIUM", "LOW"]:
            if by_impact[impact]:
                emoji = "🔥" if impact == "HIGH" else "⚡" if impact == "MEDIUM" else "💡"
                lines.append(f"\n### {emoji} {impact} IMPACT ({len(by_impact[impact])} issues)")
                
                for issue in by_impact[impact][:3]:  # Top 3 per impact
                    safe_file = sanitize_markdown(issue.file, single_line=True).replace("`", "'")
                    lines.append(f"\n**{sanitize_markdown(issue.title, single_line=True)}**")
                    lines.append(f"- File: `{safe_file}:{issue.line_number or '?'}`")
                    lines.append(f"- {sanitize_markdown(issue.description)}")
                    if issue.estimated_impact:
                        lines.append(
                            f"- 📈 Impact: {sanitize_markdown(issue.estimated_impact, single_line=True)}"
                        )
                    if issue.code_snippet:
                        lines.append(f"```\n{sanitize_code_snippet(issue.code_snippet)}\n```")
                    lines.append(f"- 💡 {sanitize_markdown(issue.recommendation)}")
                
                if len(by_impact[impact]) > 3:
                    lines.append(f"\n*...and {len(by_impact[impact]) - 3} more {impact.lower()} impact issues*")
        
        return "\n".join(lines)
    
    @classmethod
    def _format_best_practice_issues(cls, issues: list[BestPracticeIssue]) -> str:
        """Format best practice issues as markdown list"""
        lines = []
        
        # Group by category
        by_category: dict[str, list[BestPracticeIssue]] = {}
        for issue in issues:
            category = issue.category or "general"
            if category not in by_category:
                by_category[category] = []
            by_category[category].append(issue)
        
        # Format by category
        for category, cat_issues in by_category.items():
            safe_category = sanitize_markdown(category, single_line=True)
            lines.append(
                f"\n### 📐 {safe_category.replace('_', ' ').title()} ({len(cat_issues)} issues)"
            )
            
            for issue in cat_issues[:3]:  # Top 3 per category
                emoji = cls.SEVERITY_EMOJI.get(issue.severity, "•")
                safe_file = sanitize_markdown(issue.file, single_line=True).replace("`", "'")
                lines.append(f"\n{emoji} **{sanitize_markdown(issue.title, single_line=True)}**")
                lines.append(f"- File: `{safe_file}:{issue.line_number or '?'}`")
                lines.append(f"- {sanitize_markdown(issue.description)}")
                if issue.code_snippet:
                    lines.append(f"```\n{sanitize_code_snippet(issue.code_snippet)}\n```")
                lines.append(f"- 💡 {sanitize_markdown(issue.recommendation)}")
            
            if len(cat_issues) > 3:
                lines.append(f"\n*...and {len(cat_issues) - 3} more {safe_category} issues*")
        
        return "\n".join(lines)
    
    @classmethod
    def format_for_github_comment(cls, analysis: CodeAnalysisResult) -> str:
        """
        Format analysis result for GitHub PR comments
        
        Args:
            analysis: Complete code analysis result
            
        Returns:
            Formatted markdown for GitHub
        """
        # Similar to the short format but with GitHub-specific adjustments
        return cls.format_short(analysis)
    
    @classmethod
    def format_summary_table(cls, analysis: CodeAnalysisResult) -> str:
        """
        Format a compact summary table
        
        Args:
            analysis: Complete code analysis result
            
        Returns:
            Markdown table
        """
        lines = []
        lines.append("| Metric | Value |")
        lines.append("|--------|-------|")
        lines.append(f"| Risk Level | {cls.RISK_EMOJI.get(analysis.risk_level, '')} {analysis.risk_level.value.upper()} |")
        lines.append(f"| Security Issues | {len(analysis.security_findings)} |")
        lines.append(f"| Performance Issues | {len(analysis.performance_findings)} |")
        lines.append(f"| Best Practice Issues | {len(analysis.best_practice_findings)} |")
        lines.append(f"| Recommendation | {cls.APPROVAL_EMOJI.get(analysis.approval_recommendation, '')} {analysis.approval_recommendation.value.replace('_', ' ')} |")
        
        return "\n".join(lines)
    
    @classmethod
    def format_plain_text(cls, analysis: CodeAnalysisResult) -> str:
        """
        Format as plain text (no markdown)
        
        Args:
            analysis: Complete code analysis result
            
        Returns:
            Plain text summary
        """
        lines = []
        lines.append(f"Code Review Summary - PR #{analysis.pr_number}")
        lines.append("=" * 60)
        lines.append(f"Risk Level: {analysis.risk_level.value.upper()}")
        lines.append(f"Security Issues: {len(analysis.security_findings)}")
        lines.append(f"Performance Issues: {len(analysis.performance_findings)}")
        lines.append(f"Best Practice Issues: {len(analysis.best_practice_findings)}")
        lines.append(f"Recommendation: {analysis.approval_recommendation.value.replace('_', ' ').upper()}")
        lines.append(f"Status: {analysis.status.value.upper()}")
        for reason in analysis.incomplete_reasons:
            lines.append(f"  - {reason}")
        lines.append("")
        
        if analysis.executive_summary:
            lines.append("Executive Summary:")
            lines.append(analysis.executive_summary)
        
        return "\n".join(lines)
