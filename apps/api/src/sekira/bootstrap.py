"""Composition root that loads all built-in feature module plugins.

The static import list is the single place where module inclusion order is
defined. It avoids package-discovery magic and circular imports while keeping
modules decoupled from ``api/router.py``.
"""

from __future__ import annotations

from sekira.plugins import ModulePlugin, register_plugin


def _builtin_plugins() -> tuple[ModulePlugin, ...]:
    """Import and return every built-in module plugin in mount order."""

    # Imports live inside the function so importing the plugin contract does
    # not pull in the whole application module graph during bootstrap.
    from sekira.agent.plugin import plugin as agent_plugin
    from sekira.analytics.plugin import plugin as analytics_plugin
    from sekira.approvals.plugin import plugin as approvals_plugin
    from sekira.artifacts.plugin import plugin as artifacts_plugin
    from sekira.audit.plugin import plugin as audit_plugin
    from sekira.auth.plugin import plugin as auth_plugin
    from sekira.c2.plugin import plugin as c2_plugin
    from sekira.chat.plugin import plugin as chat_plugin
    from sekira.engagements.plugin import plugin as engagements_plugin
    from sekira.findings.plugin import plugin as findings_plugin
    from sekira.graph.plugin import plugin as graph_plugin
    from sekira.killchain.plugin import plugin as killchain_plugin
    from sekira.killswitch.plugin import plugin as killswitch_plugin
    from sekira.llm_profiles.plugin import plugin as llm_profiles_plugin
    from sekira.mcp_servers.plugin import plugin as mcp_servers_plugin
    from sekira.objectives.plugin import plugin as objectives_plugin
    from sekira.playbooks.plugin import plugin as playbooks_plugin
    from sekira.reports.plugin import plugin as reports_plugin
    from sekira.shell.plugin import plugin as shell_plugin
    from sekira.skills.plugin import plugin as skills_plugin
    from sekira.traffic.plugin import plugin as traffic_plugin
    from sekira.users.plugin import plugin as users_plugin

    return (
        auth_plugin,
        users_plugin,
        engagements_plugin,
        objectives_plugin,
        agent_plugin,
        llm_profiles_plugin,
        mcp_servers_plugin,
        shell_plugin,
        c2_plugin,
        killswitch_plugin,
        audit_plugin,
        chat_plugin,
        approvals_plugin,
        skills_plugin,
        playbooks_plugin,
        findings_plugin,
        traffic_plugin,
        artifacts_plugin,
        reports_plugin,
        graph_plugin,
        killchain_plugin,
        analytics_plugin,
    )


def load_plugins() -> tuple[ModulePlugin, ...]:
    """Register and return all built-in plugins in mount order."""

    plugins = _builtin_plugins()
    for plugin in plugins:
        register_plugin(plugin)
    return plugins
