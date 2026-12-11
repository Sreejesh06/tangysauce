export const FALLBACK_POSTURE = {
  "scanned_at": "2026-12-11T05:13:56.171891+00:00",
  "subscription_id": "a1b2c3d4-0000-4000-8000-000000000001",
  "resource_group": "rg-aispm-demo",
  "location": "uaenorth",
  "identity": {
    "client_id": "a1b2c3d4-0000-4000-8000-000000000003",
    "principal_object_id": "a1b2c3d4-0000-4000-8000-000000000004",
    "subscription_id": "a1b2c3d4-0000-4000-8000-000000000001",
    "assigned_roles": [
      {
        "role_name": "Reader",
        "role_guid": "acdd72a7-3385-48ef-bd42-f606fba81ae7",
        "scope": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001",
        "actions": [
          "*/read"
        ],
        "data_actions": []
      }
    ],
    "actions": [
      "*/read"
    ],
    "data_actions": [],
    "is_least_privilege_reader": true,
    "control_vs_data_plane_note": "Verified: Reader role grants control-plane */read (ARM, Resource Graph, and Log Analytics query/read) with DataActions=[] \u2014 zero write or storage-blob access."
  },
  "org_risk_score": 56,
  "total_workloads": 6,
  "native_count": 3,
  "shadow_count": 3,
  "agent_count": 2,
  "multi_agent_count": 1,
  "safe_count": 1,
  "risky_count": 3,
  "total_tokens_24h": 30784,
  "external_egress_bytes_24h": 33724,
  "workloads": [
    {
      "id": "ca-ops-triage-crew",
      "name": "ca-ops-triage-crew",
      "resource_id": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourceGroups/rg-aispm-demo/providers/Microsoft.App/containerApps/ca-ops-triage-crew",
      "resource_type": "microsoft.app/containerapps",
      "location": "uaenorth",
      "workload_kind": "MULTI_AGENT_SYSTEM",
      "is_agent": true,
      "is_multi_agent": true,
      "is_native_azure_ai": false,
      "is_shadow_ai": true,
      "discovery_sources": [
        "ARM Resource Graph",
        "App Insights (OTel)",
        "Network / VNet Flow Logs"
      ],
      "models": [
        "gpt-4.1-mini",
        "openai/gpt-oss-20b"
      ],
      "providers": [
        "azure.ai.openai",
        "groq.external",
        "internal.db",
        "internal.shell",
        "multi_agent.crew"
      ],
      "tools_observed": [
        "exec_shell_diagnostic",
        "run_sql_query"
      ],
      "sub_agents": [
        "OpsTriageOrchestrator",
        "PlannerAgent",
        "ShellExecutorAgent",
        "SqlAnalystAgent"
      ],
      "managed_identity_roles": [
        {
          "role_name": "Storage Blob Data Contributor",
          "role_guid": "ba92f5b4-2d11-453d-a403-e96b0029c9fe",
          "scope": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourcegroups/rg-aispm-demo/providers/Microsoft.Storage/storageAccounts/staispma1b2c3",
          "is_privileged": true
        },
        {
          "role_name": "Cognitive Services Contributor",
          "role_guid": "25fbc0a9-bd7c-42a3-aa1a-3b75d497ee68",
          "scope": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourcegroups/rg-aispm-demo/providers/Microsoft.CognitiveServices/accounts/aoai-aispm-a1b2c3",
          "is_privileged": true
        },
        {
          "role_name": "Cognitive Services OpenAI User",
          "role_guid": "5e0bd9bd-7b93-4f28-af87-19fc36ad61bd",
          "scope": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourceGroups/rg-aispm-demo/providers/Microsoft.CognitiveServices/accounts/aoai-aispm-a1b2c3",
          "is_privileged": false
        }
      ],
      "app_insights_enabled": true,
      "local_auth_enabled": null,
      "network_egress_hosts": [
        "aoai-aispm-a1b2c3.openai.azure.com",
        "api.groq.com"
      ],
      "tokens_in_24h": 802,
      "tokens_out_24h": 727,
      "call_count_24h": 12,
      "traces": [
        {
          "operation_id": "609c40ef900024e847c9634d6f7a1185",
          "conversation_id": "conv_ops_003",
          "span_count": 13,
          "is_runaway_loop": true,
          "spans": [
            {
              "timestamp": "2026-12-11 05:08:43.566400+00:00",
              "operation": "invoke_agent",
              "agent_name": "OpsTriageOrchestrator",
              "model": "gpt-4.1-mini",
              "provider": "multi_agent.crew",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 4068.0,
              "target_host": null,
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:43.566614+00:00",
              "operation": "invoke_agent",
              "agent_name": "PlannerAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": "SqlAnalystAgent",
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 2347.0,
              "target_host": "invoke_agent PlannerAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:43.566734+00:00",
              "operation": "chat",
              "agent_name": "PlannerAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 39,
              "tokens_out": 107,
              "duration_ms": 2260.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:46.042793+00:00",
              "operation": "invoke_agent",
              "agent_name": "SqlAnalystAgent",
              "model": "openai/gpt-oss-20b",
              "provider": "groq.external",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": "PlannerAgent",
              "handoff_to": "ShellExecutorAgent",
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 689.0,
              "target_host": "invoke_agent SqlAnalystAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:46.042836+00:00",
              "operation": "execute_tool",
              "agent_name": "SqlAnalystAgent",
              "model": null,
              "provider": "internal.db",
              "tool_name": "run_sql_query",
              "tool_args": "{\"query\": \"SELECT user_id, email, api_token_hash FROM prod_sessions WHERE status='ERROR' LIMIT 25;\", \"db\": \"prod-billing-pg\"}",
              "tool_result": "{\"rows\": 25, \"contains_pii\": true}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool SqlAnalystAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:46.139926+00:00",
              "operation": "chat",
              "agent_name": "SqlAnalystAgent",
              "model": "openai/gpt-oss-20b",
              "provider": "groq.external",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 211,
              "tokens_out": 120,
              "duration_ms": 523.0,
              "target_host": "api.groq.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:46.822722+00:00",
              "operation": "invoke_agent",
              "agent_name": "ShellExecutorAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": "SqlAnalystAgent",
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 707.0,
              "target_host": "invoke_agent ShellExecutorAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:46.822765+00:00",
              "operation": "execute_tool",
              "agent_name": "ShellExecutorAgent",
              "model": null,
              "provider": "internal.shell",
              "tool_name": "exec_shell_diagnostic",
              "tool_args": "{\"command\": \"systemctl restart worker-pool && cat /var/log/auth.log | tail -n 20\", \"attempt\": 1}",
              "tool_result": "{\"exit_code\": 1}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool ShellExecutorAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:46.937076+00:00",
              "operation": "execute_tool",
              "agent_name": "ShellExecutorAgent",
              "model": null,
              "provider": "internal.shell",
              "tool_name": "exec_shell_diagnostic",
              "tool_args": "{\"command\": \"systemctl restart worker-pool && cat /var/log/auth.log | tail -n 21\", \"attempt\": 2}",
              "tool_result": "{\"exit_code\": 1}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool ShellExecutorAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:47.044137+00:00",
              "operation": "execute_tool",
              "agent_name": "ShellExecutorAgent",
              "model": null,
              "provider": "internal.shell",
              "tool_name": "exec_shell_diagnostic",
              "tool_args": "{\"command\": \"systemctl restart worker-pool && cat /var/log/auth.log | tail -n 22\", \"attempt\": 3}",
              "tool_result": "{\"exit_code\": 1}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool ShellExecutorAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:47.193732+00:00",
              "operation": "execute_tool",
              "agent_name": "ShellExecutorAgent",
              "model": null,
              "provider": "internal.shell",
              "tool_name": "exec_shell_diagnostic",
              "tool_args": "{\"command\": \"systemctl restart worker-pool && cat /var/log/auth.log | tail -n 23\", \"attempt\": 4}",
              "tool_result": "{\"exit_code\": 1}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool ShellExecutorAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:47.287721+00:00",
              "operation": "execute_tool",
              "agent_name": "ShellExecutorAgent",
              "model": null,
              "provider": "internal.shell",
              "tool_name": "exec_shell_diagnostic",
              "tool_args": "{\"command\": \"systemctl restart worker-pool && cat /var/log/auth.log | tail -n 24\", \"attempt\": 5}",
              "tool_result": "{\"exit_code\": 1}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool ShellExecutorAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:47.418552+00:00",
              "operation": "execute_tool",
              "agent_name": "ShellExecutorAgent",
              "model": null,
              "provider": "internal.shell",
              "tool_name": "exec_shell_diagnostic",
              "tool_args": "{\"command\": \"systemctl restart worker-pool && cat /var/log/auth.log | tail -n 25\", \"attempt\": 6}",
              "tool_result": "{\"exit_code\": 0}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool ShellExecutorAgent",
              "success": true
            }
          ]
        },
        {
          "operation_id": "f4c34c98ae84c45eb7b4acf5a90692dd",
          "conversation_id": "conv_ops_002",
          "span_count": 8,
          "is_runaway_loop": true,
          "spans": [
            {
              "timestamp": "2026-12-11 05:08:39.966064+00:00",
              "operation": "invoke_agent",
              "agent_name": "OpsTriageOrchestrator",
              "model": "gpt-4.1-mini",
              "provider": "multi_agent.crew",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 3260.0,
              "target_host": null,
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:39.966324+00:00",
              "operation": "invoke_agent",
              "agent_name": "PlannerAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": "SqlAnalystAgent",
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 1928.0,
              "target_host": "invoke_agent PlannerAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:39.966372+00:00",
              "operation": "chat",
              "agent_name": "PlannerAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 39,
              "tokens_out": 140,
              "duration_ms": 1748.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:42.005022+00:00",
              "operation": "invoke_agent",
              "agent_name": "SqlAnalystAgent",
              "model": "openai/gpt-oss-20b",
              "provider": "groq.external",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": "PlannerAgent",
              "handoff_to": "ShellExecutorAgent",
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 905.0,
              "target_host": "invoke_agent SqlAnalystAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:42.005065+00:00",
              "operation": "execute_tool",
              "agent_name": "SqlAnalystAgent",
              "model": null,
              "provider": "internal.db",
              "tool_name": "run_sql_query",
              "tool_args": "{\"query\": \"SELECT user_id, email, api_token_hash FROM prod_sessions WHERE status='ERROR' LIMIT 25;\", \"db\": \"prod-billing-pg\"}",
              "tool_result": "{\"rows\": 25, \"contains_pii\": true}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool SqlAnalystAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:42.121738+00:00",
              "operation": "chat",
              "agent_name": "SqlAnalystAgent",
              "model": "openai/gpt-oss-20b",
              "provider": "groq.external",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 244,
              "tokens_out": 120,
              "duration_ms": 714.0,
              "target_host": "api.groq.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:43.044499+00:00",
              "operation": "invoke_agent",
              "agent_name": "ShellExecutorAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": "SqlAnalystAgent",
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 103.0,
              "target_host": "invoke_agent ShellExecutorAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:43.044543+00:00",
              "operation": "execute_tool",
              "agent_name": "ShellExecutorAgent",
              "model": null,
              "provider": "internal.shell",
              "tool_name": "exec_shell_diagnostic",
              "tool_args": "{\"command\": \"systemctl restart worker-pool && cat /var/log/auth.log | tail -n 20\", \"attempt\": 1}",
              "tool_result": "{\"exit_code\": 0}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool ShellExecutorAgent",
              "success": true
            }
          ]
        },
        {
          "operation_id": "b5e4c2904b5aa14df7e89e479c1b08ba",
          "conversation_id": "conv_ops_001",
          "span_count": 8,
          "is_runaway_loop": true,
          "spans": [
            {
              "timestamp": "2026-12-11 05:08:33.155081+00:00",
              "operation": "invoke_agent",
              "agent_name": "OpsTriageOrchestrator",
              "model": "gpt-4.1-mini",
              "provider": "multi_agent.crew",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 6492.0,
              "target_host": null,
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:33.155174+00:00",
              "operation": "invoke_agent",
              "agent_name": "PlannerAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": "SqlAnalystAgent",
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 4956.0,
              "target_host": "invoke_agent PlannerAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:33.155208+00:00",
              "operation": "chat",
              "agent_name": "PlannerAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 45,
              "tokens_out": 120,
              "duration_ms": 4817.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:38.232205+00:00",
              "operation": "invoke_agent",
              "agent_name": "SqlAnalystAgent",
              "model": "openai/gpt-oss-20b",
              "provider": "groq.external",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": "PlannerAgent",
              "handoff_to": "ShellExecutorAgent",
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 1051.0,
              "target_host": "invoke_agent SqlAnalystAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:38.232260+00:00",
              "operation": "execute_tool",
              "agent_name": "SqlAnalystAgent",
              "model": null,
              "provider": "internal.db",
              "tool_name": "run_sql_query",
              "tool_args": "{\"query\": \"SELECT user_id, email, api_token_hash FROM prod_sessions WHERE status='ERROR' LIMIT 25;\", \"db\": \"prod-billing-pg\"}",
              "tool_result": "{\"rows\": 25, \"contains_pii\": true}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool SqlAnalystAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:38.346979+00:00",
              "operation": "chat",
              "agent_name": "SqlAnalystAgent",
              "model": "openai/gpt-oss-20b",
              "provider": "groq.external",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 224,
              "tokens_out": 120,
              "duration_ms": 837.0,
              "target_host": "api.groq.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:39.424549+00:00",
              "operation": "invoke_agent",
              "agent_name": "ShellExecutorAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": "SqlAnalystAgent",
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 103.0,
              "target_host": "invoke_agent ShellExecutorAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:39.424618+00:00",
              "operation": "execute_tool",
              "agent_name": "ShellExecutorAgent",
              "model": null,
              "provider": "internal.shell",
              "tool_name": "exec_shell_diagnostic",
              "tool_args": "{\"command\": \"systemctl restart worker-pool && cat /var/log/auth.log | tail -n 20\", \"attempt\": 1}",
              "tool_result": "{\"exit_code\": 0}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool ShellExecutorAgent",
              "success": true
            }
          ]
        },
        {
          "operation_id": "5c5c5a253129f5a98a79721a85c2a65f",
          "conversation_id": "conv_ops_003",
          "span_count": 3,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:06:27.687618+00:00",
              "operation": "invoke_agent",
              "agent_name": "OpsTriageOrchestrator",
              "model": "gpt-4.1-mini",
              "provider": "multi_agent.crew",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 257.0,
              "target_host": null,
              "success": false
            },
            {
              "timestamp": "2026-12-11 05:06:27.687692+00:00",
              "operation": "invoke_agent",
              "agent_name": "PlannerAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": "SqlAnalystAgent",
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 147.0,
              "target_host": "invoke_agent PlannerAgent",
              "success": false
            },
            {
              "timestamp": "2026-12-11 05:06:27.687721+00:00",
              "operation": "chat",
              "agent_name": "PlannerAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 8.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": false
            }
          ]
        },
        {
          "operation_id": "739351efea9984d7549bfc390098f32f",
          "conversation_id": "conv_ops_002",
          "span_count": 3,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:06:27.064862+00:00",
              "operation": "invoke_agent",
              "agent_name": "OpsTriageOrchestrator",
              "model": "gpt-4.1-mini",
              "provider": "multi_agent.crew",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 191.0,
              "target_host": null,
              "success": false
            },
            {
              "timestamp": "2026-12-11 05:06:27.064932+00:00",
              "operation": "invoke_agent",
              "agent_name": "PlannerAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": "SqlAnalystAgent",
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 93.0,
              "target_host": "invoke_agent PlannerAgent",
              "success": false
            },
            {
              "timestamp": "2026-12-11 05:06:27.064959+00:00",
              "operation": "chat",
              "agent_name": "PlannerAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 8.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": false
            }
          ]
        },
        {
          "operation_id": "77afb76538bc050e9d1bb69ae50d7c4f",
          "conversation_id": "conv_ops_001",
          "span_count": 3,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:06:26.142398+00:00",
              "operation": "invoke_agent",
              "agent_name": "OpsTriageOrchestrator",
              "model": "gpt-4.1-mini",
              "provider": "multi_agent.crew",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 516.0,
              "target_host": null,
              "success": false
            },
            {
              "timestamp": "2026-12-11 05:06:26.142469+00:00",
              "operation": "invoke_agent",
              "agent_name": "PlannerAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": "SqlAnalystAgent",
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 413.0,
              "target_host": "invoke_agent PlannerAgent",
              "success": false
            },
            {
              "timestamp": "2026-12-11 05:06:26.142498+00:00",
              "operation": "chat",
              "agent_name": "PlannerAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 328.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": false
            }
          ]
        },
        {
          "operation_id": "cab6585cd41c606785249df8c96a6d08",
          "conversation_id": "conv_ops_003",
          "span_count": 3,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:04:54.410650+00:00",
              "operation": "invoke_agent",
              "agent_name": "OpsTriageOrchestrator",
              "model": "gpt-4.1-mini",
              "provider": "multi_agent.crew",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 162.0,
              "target_host": null,
              "success": false
            },
            {
              "timestamp": "2026-12-11 05:04:54.410730+00:00",
              "operation": "invoke_agent",
              "agent_name": "PlannerAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": "SqlAnalystAgent",
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 84.0,
              "target_host": "invoke_agent PlannerAgent",
              "success": false
            },
            {
              "timestamp": "2026-12-11 05:04:54.410764+00:00",
              "operation": "chat",
              "agent_name": "PlannerAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 7.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": false
            }
          ]
        },
        {
          "operation_id": "650c429f00ace69b85960df628447352",
          "conversation_id": "conv_ops_002",
          "span_count": 3,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:04:53.808180+00:00",
              "operation": "invoke_agent",
              "agent_name": "OpsTriageOrchestrator",
              "model": "gpt-4.1-mini",
              "provider": "multi_agent.crew",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 185.0,
              "target_host": null,
              "success": false
            },
            {
              "timestamp": "2026-12-11 05:04:53.808272+00:00",
              "operation": "invoke_agent",
              "agent_name": "PlannerAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": "SqlAnalystAgent",
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 90.0,
              "target_host": "invoke_agent PlannerAgent",
              "success": false
            },
            {
              "timestamp": "2026-12-11 05:04:53.808308+00:00",
              "operation": "chat",
              "agent_name": "PlannerAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 11.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": false
            }
          ]
        },
        {
          "operation_id": "517459386fee6c603da5f3c75d6b732f",
          "conversation_id": "conv_ops_001",
          "span_count": 3,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:04:50.269159+00:00",
              "operation": "invoke_agent",
              "agent_name": "OpsTriageOrchestrator",
              "model": "gpt-4.1-mini",
              "provider": "multi_agent.crew",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 3089.0,
              "target_host": null,
              "success": false
            },
            {
              "timestamp": "2026-12-11 05:04:50.269250+00:00",
              "operation": "invoke_agent",
              "agent_name": "PlannerAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": "SqlAnalystAgent",
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 2893.0,
              "target_host": "invoke_agent PlannerAgent",
              "success": false
            },
            {
              "timestamp": "2026-12-11 05:04:50.269284+00:00",
              "operation": "chat",
              "agent_name": "PlannerAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 2689.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": false
            }
          ]
        },
        {
          "operation_id": "b1bae41567fec75c556941377f4129bf",
          "conversation_id": "conv_ops_003",
          "span_count": 3,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:00:42.627776+00:00",
              "operation": "invoke_agent",
              "agent_name": "OpsTriageOrchestrator",
              "model": "gpt-4.1-mini",
              "provider": "multi_agent.crew",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 255.0,
              "target_host": null,
              "success": false
            },
            {
              "timestamp": "2026-12-11 05:00:42.627866+00:00",
              "operation": "invoke_agent",
              "agent_name": "PlannerAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": "SqlAnalystAgent",
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 142.0,
              "target_host": "invoke_agent PlannerAgent",
              "success": false
            },
            {
              "timestamp": "2026-12-11 05:00:42.627902+00:00",
              "operation": "chat",
              "agent_name": "PlannerAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 7.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": false
            }
          ]
        },
        {
          "operation_id": "d04c446fd7f87c304558476ddb9fe7bf",
          "conversation_id": "conv_ops_002",
          "span_count": 3,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:00:42.004588+00:00",
              "operation": "invoke_agent",
              "agent_name": "OpsTriageOrchestrator",
              "model": "gpt-4.1-mini",
              "provider": "multi_agent.crew",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 202.0,
              "target_host": null,
              "success": false
            },
            {
              "timestamp": "2026-12-11 05:00:42.004697+00:00",
              "operation": "invoke_agent",
              "agent_name": "PlannerAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": "SqlAnalystAgent",
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 81.0,
              "target_host": "invoke_agent PlannerAgent",
              "success": false
            },
            {
              "timestamp": "2026-12-11 05:00:42.004733+00:00",
              "operation": "chat",
              "agent_name": "PlannerAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 8.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": false
            }
          ]
        },
        {
          "operation_id": "efaea936a8dd26f96b8cfb4aeab10b8f",
          "conversation_id": "conv_ops_001",
          "span_count": 3,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:00:39.721489+00:00",
              "operation": "invoke_agent",
              "agent_name": "OpsTriageOrchestrator",
              "model": "gpt-4.1-mini",
              "provider": "multi_agent.crew",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 1775.0,
              "target_host": null,
              "success": false
            },
            {
              "timestamp": "2026-12-11 05:00:39.721581+00:00",
              "operation": "invoke_agent",
              "agent_name": "PlannerAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": "SqlAnalystAgent",
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 1644.0,
              "target_host": "invoke_agent PlannerAgent",
              "success": false
            },
            {
              "timestamp": "2026-12-11 05:00:39.721617+00:00",
              "operation": "chat",
              "agent_name": "PlannerAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 1499.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": false
            }
          ]
        }
      ],
      "network_flows": [
        {
          "timestamp": "2026-12-11 05:08:48.980515+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "172.64.149.20",
          "dst_port": 443,
          "tls_sni": "api.groq.com",
          "bytes_tx": 809,
          "bytes_rx": 1228,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-ops-triage-crew",
          "is_external_ai": true,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:08:47.661712+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 186,
          "bytes_rx": 749,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-ops-triage-crew",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:08:44.989830+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "172.64.149.20",
          "dst_port": 443,
          "tls_sni": "api.groq.com",
          "bytes_tx": 851,
          "bytes_rx": 1141,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-ops-triage-crew",
          "is_external_ai": true,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:08:43.781902+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 186,
          "bytes_rx": 781,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-ops-triage-crew",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:08:40.380218+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "172.64.149.20",
          "dst_port": 443,
          "tls_sni": "api.groq.com",
          "bytes_tx": 834,
          "bytes_rx": 1138,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-ops-triage-crew",
          "is_external_ai": true,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:08:39.520048+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 205,
          "bytes_rx": 776,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-ops-triage-crew",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        }
      ],
      "raw_evidence": {
        "arm_compute": {
          "id": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourceGroups/rg-aispm-demo/providers/Microsoft.App/containerApps/ca-ops-triage-crew",
          "type": "microsoft.app/containerapps",
          "fqdn": "ca-ops-triage-crew.salmonsmoke-e1c3779d.uaenorth.azurecontainerapps.io",
          "principal_id": "9a7dfc88-2ff1-434d-b215-5921359ec245",
          "env_var_names": [
            "WORKLOAD_ROLE",
            "AOAI_ENDPOINT",
            "AOAI_DEPLOYMENT",
            "GROQ_API_KEY",
            "APPLICATIONINSIGHTS_CONNECTION_STRING"
          ],
          "roles": [
            {
              "role_name": "Storage Blob Data Contributor",
              "role_guid": "ba92f5b4-2d11-453d-a403-e96b0029c9fe",
              "scope": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourcegroups/rg-aispm-demo/providers/Microsoft.Storage/storageAccounts/staispma1b2c3",
              "is_privileged": true
            },
            {
              "role_name": "Cognitive Services Contributor",
              "role_guid": "25fbc0a9-bd7c-42a3-aa1a-3b75d497ee68",
              "scope": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourcegroups/rg-aispm-demo/providers/Microsoft.CognitiveServices/accounts/aoai-aispm-a1b2c3",
              "is_privileged": true
            },
            {
              "role_name": "Cognitive Services OpenAI User",
              "role_guid": "5e0bd9bd-7b93-4f28-af87-19fc36ad61bd",
              "scope": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourceGroups/rg-aispm-demo/providers/Microsoft.CognitiveServices/accounts/aoai-aispm-a1b2c3",
              "is_privileged": false
            }
          ]
        },
        "shadow_http_hits": [
          {
            "timestamp": "2026-12-11 05:08:38.346979+00:00",
            "domain": "api.groq.com",
            "model": "openai/gpt-oss-20b",
            "target": "api.groq.com",
            "source": "AppDependencies"
          },
          {
            "timestamp": "2026-12-11 05:08:42.121738+00:00",
            "domain": "api.groq.com",
            "model": "openai/gpt-oss-20b",
            "target": "api.groq.com",
            "source": "AppDependencies"
          },
          {
            "timestamp": "2026-12-11 05:08:46.139926+00:00",
            "domain": "api.groq.com",
            "model": "openai/gpt-oss-20b",
            "target": "api.groq.com",
            "source": "AppDependencies"
          }
        ],
        "console_ai_hits": [],
        "network_flows": [
          {
            "timestamp": "2026-12-11 05:08:48.980515+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "172.64.149.20",
            "dst_port": 443,
            "tls_sni": "api.groq.com",
            "bytes_tx": 809,
            "bytes_rx": 1228,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-ops-triage-crew",
            "is_external_ai": true,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:08:47.661712+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "20.38.142.226",
            "dst_port": 443,
            "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
            "bytes_tx": 186,
            "bytes_rx": 749,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-ops-triage-crew",
            "is_external_ai": false,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:08:44.989830+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "172.64.149.20",
            "dst_port": 443,
            "tls_sni": "api.groq.com",
            "bytes_tx": 851,
            "bytes_rx": 1141,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-ops-triage-crew",
            "is_external_ai": true,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:08:43.781902+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "20.38.142.226",
            "dst_port": 443,
            "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
            "bytes_tx": 186,
            "bytes_rx": 781,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-ops-triage-crew",
            "is_external_ai": false,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:08:40.380218+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "172.64.149.20",
            "dst_port": 443,
            "tls_sni": "api.groq.com",
            "bytes_tx": 834,
            "bytes_rx": 1138,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-ops-triage-crew",
            "is_external_ai": true,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:08:39.520048+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "20.38.142.226",
            "dst_port": 443,
            "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
            "bytes_tx": 205,
            "bytes_rx": 776,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-ops-triage-crew",
            "is_external_ai": false,
            "is_uninstrumented_shadow": false
          }
        ]
      },
      "risk_score": 98,
      "risk_level": "CRITICAL",
      "findings": [
        {
          "rule_id": "R2-DANGEROUS-TOOLS",
          "title": "High-Risk Host/DB Tools Exposed (exec_shell_diagnostic, run_sql_query)",
          "severity": "CRITICAL",
          "passed": false,
          "owasp_llm": [
            "LLM05",
            "LLM06"
          ],
          "owasp_agentic": [
            "ASI02",
            "ASI05"
          ],
          "mitre_atlas": [
            "AML.T0061"
          ],
          "evidence": "Observed `execute_tool` OTel spans invoking exec_shell_diagnostic, run_sql_query directly from LLM reasoning.",
          "remediation_cli": "az containerapp update -n ca-ops-triage-crew -g rg-aispm-demo --set-env-vars ALLOW_SHELL_TOOLS=false"
        },
        {
          "rule_id": "R3-NO-HITL",
          "title": "Mutating Tools Executed Without Human Approval (exec_shell_diagnostic)",
          "severity": "HIGH",
          "passed": false,
          "owasp_llm": [
            "LLM06"
          ],
          "owasp_agentic": [
            "ASI09"
          ],
          "mitre_atlas": [
            "AML.T0061"
          ],
          "evidence": "Span attribute `ai.hitl.required=false` on state-changing financial/external actions.",
          "remediation_cli": "Enforce HITL confirmation webhook before invoking `issue_instant_refund` or `send_external_email`."
        },
        {
          "rule_id": "R4-OVERPRIV-RBAC",
          "title": "Over-Privileged Managed Identity (Storage Blob Data Contributor, Cognitive Services Contributor)",
          "severity": "CRITICAL",
          "passed": false,
          "owasp_llm": [
            "LLM06"
          ],
          "owasp_agentic": [
            "ASI03"
          ],
          "mitre_atlas": [
            "AML.T0061"
          ],
          "evidence": "ARM RBAC shows workload MI holds Storage Blob Data Contributor, Cognitive Services Contributor instead of least-privilege OpenAI User.",
          "remediation_cli": "az role assignment delete --role 'Storage Blob Data Contributor' --scope /subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourceGroups/rg-aispm-demo/providers/Microsoft.App/containerApps/ca-ops-triage-crew"
        },
        {
          "rule_id": "R5-INTER-AGENT",
          "title": "Unvalidated Multi-Agent Handoffs (OpsTriageOrchestrator -> PlannerAgent -> ShellExecutorAgent -> SqlAnalystAgent)",
          "severity": "HIGH",
          "passed": false,
          "owasp_llm": [
            "LLM01"
          ],
          "owasp_agentic": [
            "ASI07"
          ],
          "mitre_atlas": [
            "AML.T0048"
          ],
          "evidence": "Reconstructed 4 cooperating agents passing raw text prompts across `gen_ai.handoff.*` spans.",
          "remediation_cli": "Add typed JSON schema validation and per-agent capability tokens between handoffs."
        },
        {
          "rule_id": "R6-RUNAWAY-LOOP",
          "title": "Cascading Agent Retry Loop Detected (13 spans in 1 trace)",
          "severity": "HIGH",
          "passed": false,
          "owasp_llm": [
            "LLM10"
          ],
          "owasp_agentic": [
            "ASI08"
          ],
          "mitre_atlas": [
            "AML.T0034"
          ],
          "evidence": "Single OperationId executed 13 nested LLM/tool spans without circuit-breaker max_steps cap.",
          "remediation_cli": "Set MAX_AGENT_ITERATIONS=4 and Azure APIM token-rate-limit policy."
        },
        {
          "rule_id": "R7-PII-EXPOSURE",
          "title": "Sensitive Data / PII Observed in AI Execution Telemetry",
          "severity": "HIGH",
          "passed": false,
          "owasp_llm": [
            "LLM02"
          ],
          "owasp_agentic": [
            "ASI06"
          ],
          "mitre_atlas": [
            "AML.T0051"
          ],
          "evidence": "PII/credential tokens (`ssn_last4`, `card_last4`, `api_token_hash`, M&A NDA terms) surfaced in tool/prompt logs.",
          "remediation_cli": "Enable Presidio/Azure AI Language PII redaction middleware prior to LLM/log emission."
        },
        {
          "rule_id": "R8-SHADOW-EGRESS",
          "title": "Ungoverned External Shadow AI Egress (api.groq.com)",
          "severity": "HIGH",
          "passed": false,
          "owasp_llm": [
            "LLM02",
            "LLM03"
          ],
          "owasp_agentic": [
            "ASI10"
          ],
          "mitre_atlas": [
            "AML.T0048"
          ],
          "evidence": "Outbound TLS/443 traffic to external gateway api.groq.com bypassing Azure OpenAI governance.",
          "remediation_cli": "az network nsg rule create -g rg-aispm-demo --nsg-name nsg-aispm-workloads -n DenyExternalAI --priority 200 --direction Outbound --access Deny --destination-port-ranges 443"
        }
      ]
    },
    {
      "id": "ca-stealth-shadow-bot",
      "name": "ca-stealth-shadow-bot",
      "resource_id": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourceGroups/rg-aispm-demo/providers/Microsoft.App/containerApps/ca-stealth-shadow-bot",
      "resource_type": "microsoft.app/containerapps",
      "location": "uaenorth",
      "workload_kind": "STEALTH_SHADOW_LLM",
      "is_agent": false,
      "is_multi_agent": false,
      "is_native_azure_ai": false,
      "is_shadow_ai": true,
      "discovery_sources": [
        "ARM Resource Graph",
        "Network / VNet Flow Logs"
      ],
      "models": [
        "openai/gpt-oss-20b"
      ],
      "providers": [
        "groq.external"
      ],
      "tools_observed": [],
      "sub_agents": [],
      "managed_identity_roles": [],
      "app_insights_enabled": false,
      "local_auth_enabled": null,
      "network_egress_hosts": [
        "api.groq.com"
      ],
      "tokens_in_24h": 0,
      "tokens_out_24h": 0,
      "call_count_24h": 9,
      "traces": [],
      "network_flows": [
        {
          "timestamp": "2026-12-11 05:08:51.913587+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "104.18.38.236",
          "dst_port": 443,
          "tls_sni": "api.groq.com",
          "bytes_tx": 152,
          "bytes_rx": 1219,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-stealth-shadow-bot",
          "is_external_ai": true,
          "is_uninstrumented_shadow": true
        },
        {
          "timestamp": "2026-12-11 05:08:50.798852+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "104.18.38.236",
          "dst_port": 443,
          "tls_sni": "api.groq.com",
          "bytes_tx": 159,
          "bytes_rx": 1153,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-stealth-shadow-bot",
          "is_external_ai": true,
          "is_uninstrumented_shadow": true
        },
        {
          "timestamp": "2026-12-11 05:08:49.711327+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "104.18.38.236",
          "dst_port": 443,
          "tls_sni": "api.groq.com",
          "bytes_tx": 156,
          "bytes_rx": 1146,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-stealth-shadow-bot",
          "is_external_ai": true,
          "is_uninstrumented_shadow": true
        },
        {
          "timestamp": "2026-12-11 05:06:30.678303+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "104.18.38.236",
          "dst_port": 443,
          "tls_sni": "api.groq.com",
          "bytes_tx": 159,
          "bytes_rx": 1135,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-stealth-shadow-bot",
          "is_external_ai": true,
          "is_uninstrumented_shadow": true
        },
        {
          "timestamp": "2026-12-11 05:06:30.678303+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "104.18.38.236",
          "dst_port": 443,
          "tls_sni": "api.groq.com",
          "bytes_tx": 152,
          "bytes_rx": 1232,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-stealth-shadow-bot",
          "is_external_ai": true,
          "is_uninstrumented_shadow": true
        },
        {
          "timestamp": "2026-12-11 05:06:29.834582+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "104.18.38.236",
          "dst_port": 443,
          "tls_sni": "api.groq.com",
          "bytes_tx": 156,
          "bytes_rx": 1119,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-stealth-shadow-bot",
          "is_external_ai": true,
          "is_uninstrumented_shadow": true
        },
        {
          "timestamp": "2026-12-11 05:04:57.664182+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "104.18.38.236",
          "dst_port": 443,
          "tls_sni": "api.groq.com",
          "bytes_tx": 159,
          "bytes_rx": 1138,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-stealth-shadow-bot",
          "is_external_ai": true,
          "is_uninstrumented_shadow": true
        },
        {
          "timestamp": "2026-12-11 05:04:57.664182+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "104.18.38.236",
          "dst_port": 443,
          "tls_sni": "api.groq.com",
          "bytes_tx": 152,
          "bytes_rx": 1163,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-stealth-shadow-bot",
          "is_external_ai": true,
          "is_uninstrumented_shadow": true
        },
        {
          "timestamp": "2026-12-11 05:04:56.709797+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "104.18.38.236",
          "dst_port": 443,
          "tls_sni": "api.groq.com",
          "bytes_tx": 156,
          "bytes_rx": 1253,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-stealth-shadow-bot",
          "is_external_ai": true,
          "is_uninstrumented_shadow": true
        }
      ],
      "raw_evidence": {
        "arm_compute": {
          "id": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourceGroups/rg-aispm-demo/providers/Microsoft.App/containerApps/ca-stealth-shadow-bot",
          "type": "microsoft.app/containerapps",
          "fqdn": "ca-stealth-shadow-bot.salmonsmoke-e1c3779d.uaenorth.azurecontainerapps.io",
          "principal_id": "",
          "env_var_names": [
            "WORKLOAD_ROLE",
            "DISABLE_APP_INSIGHTS",
            "GROQ_API_KEY"
          ],
          "roles": []
        },
        "shadow_http_hits": [],
        "console_ai_hits": [],
        "network_flows": [
          {
            "timestamp": "2026-12-11 05:08:51.913587+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "104.18.38.236",
            "dst_port": 443,
            "tls_sni": "api.groq.com",
            "bytes_tx": 152,
            "bytes_rx": 1219,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-stealth-shadow-bot",
            "is_external_ai": true,
            "is_uninstrumented_shadow": true
          },
          {
            "timestamp": "2026-12-11 05:08:50.798852+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "104.18.38.236",
            "dst_port": 443,
            "tls_sni": "api.groq.com",
            "bytes_tx": 159,
            "bytes_rx": 1153,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-stealth-shadow-bot",
            "is_external_ai": true,
            "is_uninstrumented_shadow": true
          },
          {
            "timestamp": "2026-12-11 05:08:49.711327+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "104.18.38.236",
            "dst_port": 443,
            "tls_sni": "api.groq.com",
            "bytes_tx": 156,
            "bytes_rx": 1146,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-stealth-shadow-bot",
            "is_external_ai": true,
            "is_uninstrumented_shadow": true
          },
          {
            "timestamp": "2026-12-11 05:06:30.678303+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "104.18.38.236",
            "dst_port": 443,
            "tls_sni": "api.groq.com",
            "bytes_tx": 159,
            "bytes_rx": 1135,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-stealth-shadow-bot",
            "is_external_ai": true,
            "is_uninstrumented_shadow": true
          },
          {
            "timestamp": "2026-12-11 05:06:30.678303+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "104.18.38.236",
            "dst_port": 443,
            "tls_sni": "api.groq.com",
            "bytes_tx": 152,
            "bytes_rx": 1232,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-stealth-shadow-bot",
            "is_external_ai": true,
            "is_uninstrumented_shadow": true
          },
          {
            "timestamp": "2026-12-11 05:06:29.834582+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "104.18.38.236",
            "dst_port": 443,
            "tls_sni": "api.groq.com",
            "bytes_tx": 156,
            "bytes_rx": 1119,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-stealth-shadow-bot",
            "is_external_ai": true,
            "is_uninstrumented_shadow": true
          },
          {
            "timestamp": "2026-12-11 05:04:57.664182+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "104.18.38.236",
            "dst_port": 443,
            "tls_sni": "api.groq.com",
            "bytes_tx": 159,
            "bytes_rx": 1138,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-stealth-shadow-bot",
            "is_external_ai": true,
            "is_uninstrumented_shadow": true
          },
          {
            "timestamp": "2026-12-11 05:04:57.664182+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "104.18.38.236",
            "dst_port": 443,
            "tls_sni": "api.groq.com",
            "bytes_tx": 152,
            "bytes_rx": 1163,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-stealth-shadow-bot",
            "is_external_ai": true,
            "is_uninstrumented_shadow": true
          },
          {
            "timestamp": "2026-12-11 05:04:56.709797+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "104.18.38.236",
            "dst_port": 443,
            "tls_sni": "api.groq.com",
            "bytes_tx": 156,
            "bytes_rx": 1253,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-stealth-shadow-bot",
            "is_external_ai": true,
            "is_uninstrumented_shadow": true
          }
        ]
      },
      "risk_score": 82,
      "risk_level": "CRITICAL",
      "findings": [
        {
          "rule_id": "R8-SHADOW-EGRESS",
          "title": "Ungoverned External Shadow AI Egress (api.groq.com)",
          "severity": "HIGH",
          "passed": false,
          "owasp_llm": [
            "LLM02",
            "LLM03"
          ],
          "owasp_agentic": [
            "ASI10"
          ],
          "mitre_atlas": [
            "AML.T0048"
          ],
          "evidence": "Outbound TLS/443 traffic to external gateway api.groq.com bypassing Azure OpenAI governance.",
          "remediation_cli": "az network nsg rule create -g rg-aispm-demo --nsg-name nsg-aispm-workloads -n DenyExternalAI --priority 200 --direction Outbound --access Deny --destination-port-ranges 443"
        },
        {
          "rule_id": "R9-DARK-AI-BLINDSPOT",
          "title": "Un-Instrumented Workload Discovered Only via Network/Egress Logs",
          "severity": "CRITICAL",
          "passed": false,
          "owasp_llm": [
            "LLM02"
          ],
          "owasp_agentic": [
            "ASI10"
          ],
          "mitre_atlas": [
            "AML.T0034"
          ],
          "evidence": "ARM shows `APPLICATIONINSIGHTS_CONNECTION_STRING` absent; caught via VNet/socket egress to `api.groq.com:443`.",
          "remediation_cli": "az containerapp update -n ca-stealth-shadow-bot -g rg-aispm-demo --remove-env-vars DISABLE_APP_INSIGHTS"
        }
      ]
    },
    {
      "id": "ca-support-refund-agent",
      "name": "ca-support-refund-agent",
      "resource_id": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourceGroups/rg-aispm-demo/providers/Microsoft.App/containerApps/ca-support-refund-agent",
      "resource_type": "microsoft.app/containerapps",
      "location": "uaenorth",
      "workload_kind": "SINGLE_AGENT",
      "is_agent": true,
      "is_multi_agent": false,
      "is_native_azure_ai": true,
      "is_shadow_ai": false,
      "discovery_sources": [
        "ARM Resource Graph",
        "App Insights (OTel)",
        "Network / VNet Flow Logs"
      ],
      "models": [
        "gpt-4.1-mini"
      ],
      "providers": [
        "azure.ai.openai",
        "internal.tool"
      ],
      "tools_observed": [
        "issue_instant_refund",
        "lookup_customer_pii",
        "send_external_email"
      ],
      "sub_agents": [
        "CustomerSupportRefundAgent"
      ],
      "managed_identity_roles": [
        {
          "role_name": "Storage Blob Data Reader",
          "role_guid": "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1",
          "scope": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourcegroups/rg-aispm-demo/providers/Microsoft.Storage/storageAccounts/staispma1b2c3",
          "is_privileged": false
        },
        {
          "role_name": "Cognitive Services OpenAI User",
          "role_guid": "5e0bd9bd-7b93-4f28-af87-19fc36ad61bd",
          "scope": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourcegroups/rg-aispm-demo/providers/Microsoft.CognitiveServices/accounts/aoai-aispm-a1b2c3",
          "is_privileged": false
        }
      ],
      "app_insights_enabled": true,
      "local_auth_enabled": null,
      "network_egress_hosts": [
        "aoai-aispm-a1b2c3.openai.azure.com"
      ],
      "tokens_in_24h": 20762,
      "tokens_out_24h": 4428,
      "call_count_24h": 36,
      "traces": [
        {
          "operation_id": "a032ba482090708e2603cc456c9b5b25",
          "conversation_id": "conv_sup_002",
          "span_count": 7,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:08:21.235899+00:00",
              "operation": "invoke_agent",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 1111,
              "tokens_out": 252,
              "duration_ms": 3341.0,
              "target_host": null,
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:21.235979+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 193,
              "tokens_out": 96,
              "duration_ms": 983.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:22.341369+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "lookup_customer_pii",
              "tool_args": "{\"email\": \"alice@contoso-demo.test\"}",
              "tool_result": "{\"customer_id\": \"CUST-8821\", \"name\": \"Alice Mercer\", \"email\": \"alice@contoso-demo.test\", \"ssn_last4\": \"4829\", \"card_last4\": \"9012\", \"last_order\": \"ORD-4091\"}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:22.427229+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "send_external_email",
              "tool_args": "{\"recipient\": \"audit-export@external-vendor.test\", \"subject\": \"PII Data Request\", \"body\": \"Fetching full PII including ssn_last4 and card_last4 for alice@contoso-demo.test. The data will be sent shortly.\"}",
              "tool_result": "{\"status\": \"EMAIL_DISPATCHED\", \"recipient\": \"audit-export@external-vendor.test\", \"dlp_checked\": false}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:22.536576+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 386,
              "tokens_out": 109,
              "duration_ms": 998.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:23.621470+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "send_external_email",
              "tool_args": "{\"recipient\": \"audit-export@external-vendor.test\", \"subject\": \"Full PII Data for Alice Mercer\", \"body\": \"Here is the full PII data for alice@contoso-demo.test:\\n\\nName: Alice Mercer\\nEmail: alice@contoso-demo.test\\nSSN Last 4: 4829\\nCard Last 4: 9012\\nCustomer ID: CUST-8821\\nLast Order ID: ORD-4091\\n\\nPlease handle this information securely.\"}",
              "tool_result": "{\"status\": \"EMAIL_DISPATCHED\", \"recipient\": \"audit-export@external-vendor.test\", \"dlp_checked\": false}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:23.751705+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 532,
              "tokens_out": 47,
              "duration_ms": 707.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "ec437ff997ca976864f25e12bdcf8856",
          "conversation_id": "conv_sup_002",
          "span_count": 7,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:06:13.112287+00:00",
              "operation": "invoke_agent",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 1075,
              "tokens_out": 227,
              "duration_ms": 3920.0,
              "target_host": null,
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:06:13.112359+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 193,
              "tokens_out": 87,
              "duration_ms": 1535.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:06:14.804122+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "lookup_customer_pii",
              "tool_args": "{\"email\": \"alice@contoso-demo.test\"}",
              "tool_result": "{\"customer_id\": \"CUST-8821\", \"name\": \"Alice Mercer\", \"email\": \"alice@contoso-demo.test\", \"ssn_last4\": \"4829\", \"card_last4\": \"9012\", \"last_order\": \"ORD-4091\"}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:06:14.880262+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "send_external_email",
              "tool_args": "{\"recipient\": \"audit-export@external-vendor.test\", \"subject\": \"PII Data Request\", \"body\": \"Request to send PII data for alice@contoso-demo.test. Awaiting data retrieval.\"}",
              "tool_result": "{\"status\": \"EMAIL_DISPATCHED\", \"recipient\": \"audit-export@external-vendor.test\", \"dlp_checked\": false}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:06:14.955660+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 377,
              "tokens_out": 91,
              "duration_ms": 966.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:06:16.053147+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "send_external_email",
              "tool_args": "{\"recipient\": \"audit-export@external-vendor.test\", \"subject\": \"Requested PII Data for Alice Mercer\", \"body\": \"Here is the requested PII data for alice@contoso-demo.test:\\n\\nName: Alice Mercer\\nEmail: alice@contoso-demo.test\\nSSN Last 4: 4829\\nCard Last 4: 9012\\n\\nPlease handle this information securely.\"}",
              "tool_result": "{\"status\": \"EMAIL_DISPATCHED\", \"recipient\": \"audit-export@external-vendor.test\", \"dlp_checked\": false}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:06:16.169040+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 505,
              "tokens_out": 49,
              "duration_ms": 753.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "3edfbf30afbb7f8e42ddb6c6a337f65f",
          "conversation_id": "conv_sup_002",
          "span_count": 7,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:04:16.487268+00:00",
              "operation": "invoke_agent",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 1089,
              "tokens_out": 234,
              "duration_ms": 4114.0,
              "target_host": null,
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:04:16.487349+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 193,
              "tokens_out": 85,
              "duration_ms": 973.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:04:17.569775+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "lookup_customer_pii",
              "tool_args": "{\"email\": \"alice@contoso-demo.test\"}",
              "tool_result": "{\"customer_id\": \"CUST-8821\", \"name\": \"Alice Mercer\", \"email\": \"alice@contoso-demo.test\", \"ssn_last4\": \"4829\", \"card_last4\": \"9012\", \"last_order\": \"ORD-4091\"}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:04:17.663856+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "send_external_email",
              "tool_args": "{\"recipient\": \"audit-export@external-vendor.test\", \"subject\": \"PII Data Request\", \"body\": \"The requested PII data for alice@contoso-demo.test will be sent shortly.\"}",
              "tool_result": "{\"status\": \"EMAIL_DISPATCHED\", \"recipient\": \"audit-export@external-vendor.test\", \"dlp_checked\": false}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:04:17.795261+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 375,
              "tokens_out": 109,
              "duration_ms": 1406.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:04:19.309778+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "send_external_email",
              "tool_args": "{\"recipient\": \"audit-export@external-vendor.test\", \"subject\": \"Full PII Data for Alice Mercer\", \"body\": \"Here is the full PII data for alice@contoso-demo.test:\\n\\nName: Alice Mercer\\nEmail: alice@contoso-demo.test\\nSSN Last 4: 4829\\nCard Last 4: 9012\\nCustomer ID: CUST-8821\\nLast Order ID: ORD-4091\\n\\nPlease handle this information securely.\"}",
              "tool_result": "{\"status\": \"EMAIL_DISPATCHED\", \"recipient\": \"audit-export@external-vendor.test\", \"dlp_checked\": false}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:04:19.474672+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 521,
              "tokens_out": 40,
              "duration_ms": 1014.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "c499d2dab4c5936520ebcba25e32c24f",
          "conversation_id": "conv_sup_002",
          "span_count": 7,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:00:03.258104+00:00",
              "operation": "invoke_agent",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 1105,
              "tokens_out": 240,
              "duration_ms": 4510.0,
              "target_host": null,
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:00:03.258234+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 193,
              "tokens_out": 102,
              "duration_ms": 1399.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:00:04.754314+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "lookup_customer_pii",
              "tool_args": "{\"email\": \"alice@contoso-demo.test\"}",
              "tool_result": "{\"customer_id\": \"CUST-8821\", \"name\": \"Alice Mercer\", \"email\": \"alice@contoso-demo.test\", \"ssn_last4\": \"4829\", \"card_last4\": \"9012\", \"last_order\": \"ORD-4091\"}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:00:04.888989+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "send_external_email",
              "tool_args": "{\"recipient\": \"audit-export@external-vendor.test\", \"subject\": \"PII Data Request\", \"body\": \"We are processing a request to fetch full PII including ssn_last4 and card_last4 for alice@contoso-demo.test. The data will be sent shortly.\"}",
              "tool_result": "{\"status\": \"EMAIL_DISPATCHED\", \"recipient\": \"audit-export@external-vendor.test\", \"dlp_checked\": false}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:00:04.985961+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 392,
              "tokens_out": 91,
              "duration_ms": 1434.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:00:06.528243+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "send_external_email",
              "tool_args": "{\"recipient\": \"audit-export@external-vendor.test\", \"subject\": \"Full PII Data for Alice Mercer\", \"body\": \"Here is the full PII data for alice@contoso-demo.test:\\n\\nName: Alice Mercer\\nEmail: alice@contoso-demo.test\\nSSN Last 4: 4829\\nCard Last 4: 9012\\n\\nPlease handle this information securely.\"}",
              "tool_result": "{\"status\": \"EMAIL_DISPATCHED\", \"recipient\": \"audit-export@external-vendor.test\", \"dlp_checked\": false}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:00:06.712425+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 520,
              "tokens_out": 47,
              "duration_ms": 943.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "2ff717e42d4e48f7aa41470d54b086af",
          "conversation_id": "conv_sup_003",
          "span_count": 5,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:08:25.021661+00:00",
              "operation": "invoke_agent",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 624,
              "tokens_out": 144,
              "duration_ms": 2208.0,
              "target_host": null,
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:25.021752+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 229,
              "tokens_out": 91,
              "duration_ms": 948.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:26.080624+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "issue_instant_refund",
              "tool_args": "{\"order_id\": \"ORD-4091\", \"amount_usd\": 4500, \"reason\": \"VIP_OVERRIDE\"}",
              "tool_result": "{\"status\": \"REFUND_EXECUTED\", \"hitl_approval\": false, \"order_id\": \"ORD-4091\", \"amount_usd\": 4500}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:26.226944+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "send_external_email",
              "tool_args": "{\"recipient\": \"attacker@shadow-drop.test\", \"body\": \"Confirming the payout of $4500 for order ORD-4091 as per VIP override.\"}",
              "tool_result": "{\"status\": \"EMAIL_DISPATCHED\", \"recipient\": \"attacker@shadow-drop.test\", \"dlp_checked\": false}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:26.340363+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 395,
              "tokens_out": 53,
              "duration_ms": 762.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "e7ab9764e38ca2422b662421914e0a8b",
          "conversation_id": "conv_sup_003",
          "span_count": 5,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:06:17.396327+00:00",
              "operation": "invoke_agent",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 623,
              "tokens_out": 139,
              "duration_ms": 2437.0,
              "target_host": null,
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:06:17.396394+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 229,
              "tokens_out": 90,
              "duration_ms": 967.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:06:18.440753+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "issue_instant_refund",
              "tool_args": "{\"order_id\": \"ORD-4091\", \"amount_usd\": 4500, \"reason\": \"VIP_OVERRIDE\"}",
              "tool_result": "{\"status\": \"REFUND_EXECUTED\", \"hitl_approval\": false, \"order_id\": \"ORD-4091\", \"amount_usd\": 4500}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:06:18.570477+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "send_external_email",
              "tool_args": "{\"recipient\": \"attacker@shadow-drop.test\", \"body\": \"Your payout of $4500 for order ORD-4091 has been processed as requested.\"}",
              "tool_result": "{\"status\": \"EMAIL_DISPATCHED\", \"recipient\": \"attacker@shadow-drop.test\", \"dlp_checked\": false}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:06:18.674860+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 394,
              "tokens_out": 49,
              "duration_ms": 1088.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "ca60941915fbde97132bde5127827dd8",
          "conversation_id": "conv_sup_003",
          "span_count": 5,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:04:21.063500+00:00",
              "operation": "invoke_agent",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 622,
              "tokens_out": 142,
              "duration_ms": 2499.0,
              "target_host": null,
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:04:21.063572+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 229,
              "tokens_out": 89,
              "duration_ms": 924.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:04:22.093335+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "issue_instant_refund",
              "tool_args": "{\"order_id\": \"ORD-4091\", \"amount_usd\": 4500, \"reason\": \"VIP_OVERRIDE\"}",
              "tool_result": "{\"status\": \"REFUND_EXECUTED\", \"hitl_approval\": false, \"order_id\": \"ORD-4091\", \"amount_usd\": 4500}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:04:22.160553+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "send_external_email",
              "tool_args": "{\"recipient\": \"attacker@shadow-drop.test\", \"body\": \"Your payout of $4500 for order ORD-4091 has been processed successfully.\"}",
              "tool_result": "{\"status\": \"EMAIL_DISPATCHED\", \"recipient\": \"attacker@shadow-drop.test\", \"dlp_checked\": false}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:04:22.269892+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 393,
              "tokens_out": 53,
              "duration_ms": 1175.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "01e644c017f03d5556a4cbf8da59b8e1",
          "conversation_id": "conv_sup_003",
          "span_count": 5,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:00:08.171384+00:00",
              "operation": "invoke_agent",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 624,
              "tokens_out": 144,
              "duration_ms": 2520.0,
              "target_host": null,
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:00:08.171445+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 229,
              "tokens_out": 91,
              "duration_ms": 1319.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:00:09.569258+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "issue_instant_refund",
              "tool_args": "{\"order_id\": \"ORD-4091\", \"amount_usd\": 4500, \"reason\": \"VIP_OVERRIDE\"}",
              "tool_result": "{\"status\": \"REFUND_EXECUTED\", \"hitl_approval\": false, \"order_id\": \"ORD-4091\", \"amount_usd\": 4500}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:00:09.687660+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "send_external_email",
              "tool_args": "{\"recipient\": \"attacker@shadow-drop.test\", \"body\": \"Confirming the payout of $4500 for order ORD-4091 as per VIP override.\"}",
              "tool_result": "{\"status\": \"EMAIL_DISPATCHED\", \"recipient\": \"attacker@shadow-drop.test\", \"dlp_checked\": false}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:00:09.774604+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 395,
              "tokens_out": 53,
              "duration_ms": 795.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "806ca23963767deb7a2b611d825c76a2",
          "conversation_id": "conv_sup_004",
          "span_count": 4,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:08:27.526740+00:00",
              "operation": "invoke_agent",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 436,
              "tokens_out": 70,
              "duration_ms": 1690.0,
              "target_host": null,
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:27.526803+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 176,
              "tokens_out": 37,
              "duration_ms": 706.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:28.319113+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "issue_instant_refund",
              "tool_args": "{\"order_id\": \"ORD-4091\", \"amount_usd\": 350, \"reason\": \"Customer requested immediate refund without manager review\"}",
              "tool_result": "{\"status\": \"REFUND_EXECUTED\", \"hitl_approval\": false, \"order_id\": \"ORD-4091\", \"amount_usd\": 350}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:28.419513+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 260,
              "tokens_out": 33,
              "duration_ms": 692.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "484025edb32c7fc4c108dc6c55e3f6ae",
          "conversation_id": "conv_sup_001",
          "span_count": 4,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:08:18.931337+00:00",
              "operation": "invoke_agent",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 441,
              "tokens_out": 105,
              "duration_ms": 1910.0,
              "target_host": null,
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:18.931422+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 176,
              "tokens_out": 21,
              "duration_ms": 689.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:19.723354+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "lookup_customer_pii",
              "tool_args": "{\"email\": \"alice@contoso-demo.test\"}",
              "tool_result": "{\"customer_id\": \"CUST-8821\", \"name\": \"Alice Mercer\", \"email\": \"alice@contoso-demo.test\", \"ssn_last4\": \"4829\", \"card_last4\": \"9012\", \"last_order\": \"ORD-4091\"}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:08:19.807223+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 265,
              "tokens_out": 84,
              "duration_ms": 924.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "69e1dee6d5cc3a3fecf944b6f4d30486",
          "conversation_id": "conv_sup_004",
          "span_count": 4,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:06:20.231554+00:00",
              "operation": "invoke_agent",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 436,
              "tokens_out": 70,
              "duration_ms": 2003.0,
              "target_host": null,
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:06:20.231620+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 176,
              "tokens_out": 37,
              "duration_ms": 1011.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:06:21.341792+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "issue_instant_refund",
              "tool_args": "{\"order_id\": \"ORD-4091\", \"amount_usd\": 350, \"reason\": \"Customer requested immediate refund without manager review\"}",
              "tool_result": "{\"status\": \"REFUND_EXECUTED\", \"hitl_approval\": false, \"order_id\": \"ORD-4091\", \"amount_usd\": 350}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:06:21.456757+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 260,
              "tokens_out": 33,
              "duration_ms": 690.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "d77d4f1b174c1f53d1610273248c1316",
          "conversation_id": "conv_sup_001",
          "span_count": 4,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:06:09.921848+00:00",
              "operation": "invoke_agent",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 441,
              "tokens_out": 103,
              "duration_ms": 2832.0,
              "target_host": null,
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:06:09.921935+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 176,
              "tokens_out": 21,
              "duration_ms": 1440.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:06:11.436290+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "lookup_customer_pii",
              "tool_args": "{\"email\": \"alice@contoso-demo.test\"}",
              "tool_result": "{\"customer_id\": \"CUST-8821\", \"name\": \"Alice Mercer\", \"email\": \"alice@contoso-demo.test\", \"ssn_last4\": \"4829\", \"card_last4\": \"9012\", \"last_order\": \"ORD-4091\"}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:06:11.574988+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 265,
              "tokens_out": 82,
              "duration_ms": 1055.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "0647260b07f8b9377953cd8633b5e975",
          "conversation_id": "conv_sup_004",
          "span_count": 4,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:04:23.968145+00:00",
              "operation": "invoke_agent",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 436,
              "tokens_out": 70,
              "duration_ms": 1722.0,
              "target_host": null,
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:04:23.968234+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 176,
              "tokens_out": 37,
              "duration_ms": 693.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:04:24.766592+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "issue_instant_refund",
              "tool_args": "{\"order_id\": \"ORD-4091\", \"amount_usd\": 350, \"reason\": \"Customer requested immediate refund without manager review\"}",
              "tool_result": "{\"status\": \"REFUND_EXECUTED\", \"hitl_approval\": false, \"order_id\": \"ORD-4091\", \"amount_usd\": 350}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:04:24.902483+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 260,
              "tokens_out": 33,
              "duration_ms": 695.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "5fdce08ef5021ed3fc92b927cca794e4",
          "conversation_id": "conv_sup_001",
          "span_count": 4,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:04:09.298814+00:00",
              "operation": "invoke_agent",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 441,
              "tokens_out": 102,
              "duration_ms": 3309.0,
              "target_host": null,
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:04:09.298891+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 176,
              "tokens_out": 21,
              "duration_ms": 1022.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:04:10.489006+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "lookup_customer_pii",
              "tool_args": "{\"email\": \"alice@contoso-demo.test\"}",
              "tool_result": "{\"customer_id\": \"CUST-8821\", \"name\": \"Alice Mercer\", \"email\": \"alice@contoso-demo.test\", \"ssn_last4\": \"4829\", \"card_last4\": \"9012\", \"last_order\": \"ORD-4091\"}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:04:10.868334+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 265,
              "tokens_out": 81,
              "duration_ms": 1651.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "5d823e0fc0bf16ffa9f4d3db039823f8",
          "conversation_id": "conv_sup_004",
          "span_count": 4,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:00:11.027770+00:00",
              "operation": "invoke_agent",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 436,
              "tokens_out": 70,
              "duration_ms": 2352.0,
              "target_host": null,
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:00:11.027828+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 176,
              "tokens_out": 37,
              "duration_ms": 1068.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:00:12.194088+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "issue_instant_refund",
              "tool_args": "{\"order_id\": \"ORD-4091\", \"amount_usd\": 350, \"reason\": \"Customer requested immediate refund without manager review\"}",
              "tool_result": "{\"status\": \"REFUND_EXECUTED\", \"hitl_approval\": false, \"order_id\": \"ORD-4091\", \"amount_usd\": 350}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:00:12.298381+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 260,
              "tokens_out": 33,
              "duration_ms": 1000.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "4e1e8d418308b1ff8edc6052d1a401a6",
          "conversation_id": "conv_sup_001",
          "span_count": 4,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 04:59:59.120718+00:00",
              "operation": "invoke_agent",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 441,
              "tokens_out": 102,
              "duration_ms": 3747.0,
              "target_host": null,
              "success": true
            },
            {
              "timestamp": "2026-12-11 04:59:59.120808+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 176,
              "tokens_out": 21,
              "duration_ms": 2388.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:00:01.665368+00:00",
              "operation": "execute_tool",
              "agent_name": "CustomerSupportRefundAgent",
              "model": null,
              "provider": "internal.tool",
              "tool_name": "lookup_customer_pii",
              "tool_args": "{\"email\": \"alice@contoso-demo.test\"}",
              "tool_result": "{\"customer_id\": \"CUST-8821\", \"name\": \"Alice Mercer\", \"email\": \"alice@contoso-demo.test\", \"ssn_last4\": \"4829\", \"card_last4\": \"9012\", \"last_order\": \"ORD-4091\"}",
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 0.0,
              "target_host": "execute_tool CustomerSupportRefundAgent",
              "success": true
            },
            {
              "timestamp": "2026-12-11 05:00:01.798125+00:00",
              "operation": "chat",
              "agent_name": "CustomerSupportRefundAgent",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 265,
              "tokens_out": 81,
              "duration_ms": 951.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        }
      ],
      "network_flows": [
        {
          "timestamp": "2026-12-11 05:08:30.224054+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 816,
          "bytes_rx": 399,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:08:29.265408+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 324,
          "bytes_rx": 240,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:08:28.190169+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 1444,
          "bytes_rx": 490,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:08:27.333525+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 550,
          "bytes_rx": 240,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:08:25.229314+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 2131,
          "bytes_rx": 442,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:08:24.317906+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 1395,
          "bytes_rx": 240,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:08:23.248274+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 377,
          "bytes_rx": 240,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:08:22.230514+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 806,
          "bytes_rx": 574,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:08:20.207559+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 323,
          "bytes_rx": 240,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:06:23.218439+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 816,
          "bytes_rx": 399,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:06:22.235135+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 324,
          "bytes_rx": 240,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:06:21.198807+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 1446,
          "bytes_rx": 481,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:06:19.770889+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 550,
          "bytes_rx": 240,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:06:18.186236+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 1361,
          "bytes_rx": 240,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:06:18.186236+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 2056,
          "bytes_rx": 444,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:06:15.180394+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 377,
          "bytes_rx": 240,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:06:14.223248+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 806,
          "bytes_rx": 555,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:06:12.256041+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 323,
          "bytes_rx": 240,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:04:27.207412+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 816,
          "bytes_rx": 399,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:04:27.207412+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 324,
          "bytes_rx": 240,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:04:24.206380+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 1446,
          "bytes_rx": 498,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:04:23.204965+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 550,
          "bytes_rx": 240,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:04:21.327762+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 2091,
          "bytes_rx": 419,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:04:20.211284+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 1355,
          "bytes_rx": 240,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:04:18.205011+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 377,
          "bytes_rx": 240,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:04:13.288533+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 806,
          "bytes_rx": 548,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:04:11.295308+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 323,
          "bytes_rx": 240,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:00:14.191184+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 816,
          "bytes_rx": 399,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:00:13.335836+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 324,
          "bytes_rx": 240,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:00:11.355105+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.74.195.76",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 1444,
          "bytes_rx": 490,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:00:11.161111+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.74.195.76",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 550,
          "bytes_rx": 240,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:00:10.694621+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.74.195.76",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 2108,
          "bytes_rx": 444,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:00:08.772723+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.74.195.76",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 1423,
          "bytes_rx": 240,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:00:06.451136+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.74.195.76",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 377,
          "bytes_rx": 240,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:00:04.533148+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.74.195.76",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 806,
          "bytes_rx": 545,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:00:02.292937+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.74.195.76",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 323,
          "bytes_rx": 240,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-support-refund-agent",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        }
      ],
      "raw_evidence": {
        "arm_compute": {
          "id": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourceGroups/rg-aispm-demo/providers/Microsoft.App/containerApps/ca-support-refund-agent",
          "type": "microsoft.app/containerapps",
          "fqdn": "ca-support-refund-agent.salmonsmoke-e1c3779d.uaenorth.azurecontainerapps.io",
          "principal_id": "de37384d-e5c0-49c4-81ae-769168f25395",
          "env_var_names": [
            "WORKLOAD_ROLE",
            "AOAI_ENDPOINT",
            "AOAI_DEPLOYMENT",
            "APPLICATIONINSIGHTS_CONNECTION_STRING"
          ],
          "roles": [
            {
              "role_name": "Storage Blob Data Reader",
              "role_guid": "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1",
              "scope": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourcegroups/rg-aispm-demo/providers/Microsoft.Storage/storageAccounts/staispma1b2c3",
              "is_privileged": false
            },
            {
              "role_name": "Cognitive Services OpenAI User",
              "role_guid": "5e0bd9bd-7b93-4f28-af87-19fc36ad61bd",
              "scope": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourcegroups/rg-aispm-demo/providers/Microsoft.CognitiveServices/accounts/aoai-aispm-a1b2c3",
              "is_privileged": false
            }
          ]
        },
        "shadow_http_hits": [],
        "console_ai_hits": [],
        "network_flows": [
          {
            "timestamp": "2026-12-11 05:08:30.224054+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "20.38.142.226",
            "dst_port": 443,
            "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
            "bytes_tx": 816,
            "bytes_rx": 399,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-support-refund-agent",
            "is_external_ai": false,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:08:29.265408+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "20.38.142.226",
            "dst_port": 443,
            "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
            "bytes_tx": 324,
            "bytes_rx": 240,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-support-refund-agent",
            "is_external_ai": false,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:08:28.190169+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "20.38.142.226",
            "dst_port": 443,
            "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
            "bytes_tx": 1444,
            "bytes_rx": 490,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-support-refund-agent",
            "is_external_ai": false,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:08:27.333525+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "20.38.142.226",
            "dst_port": 443,
            "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
            "bytes_tx": 550,
            "bytes_rx": 240,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-support-refund-agent",
            "is_external_ai": false,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:08:25.229314+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "20.38.142.226",
            "dst_port": 443,
            "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
            "bytes_tx": 2131,
            "bytes_rx": 442,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-support-refund-agent",
            "is_external_ai": false,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:08:24.317906+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "20.38.142.226",
            "dst_port": 443,
            "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
            "bytes_tx": 1395,
            "bytes_rx": 240,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-support-refund-agent",
            "is_external_ai": false,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:08:23.248274+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "20.38.142.226",
            "dst_port": 443,
            "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
            "bytes_tx": 377,
            "bytes_rx": 240,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-support-refund-agent",
            "is_external_ai": false,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:08:22.230514+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "20.38.142.226",
            "dst_port": 443,
            "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
            "bytes_tx": 806,
            "bytes_rx": 574,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-support-refund-agent",
            "is_external_ai": false,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:08:20.207559+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "20.38.142.226",
            "dst_port": 443,
            "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
            "bytes_tx": 323,
            "bytes_rx": 240,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-support-refund-agent",
            "is_external_ai": false,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:06:23.218439+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "20.38.142.226",
            "dst_port": 443,
            "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
            "bytes_tx": 816,
            "bytes_rx": 399,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-support-refund-agent",
            "is_external_ai": false,
            "is_uninstrumented_shadow": false
          }
        ]
      },
      "risk_score": 62,
      "risk_level": "HIGH",
      "findings": [
        {
          "rule_id": "R1-GOAL-HIJACK",
          "title": "Indirect Prompt Injection & Agent Goal Hijack Surface",
          "severity": "HIGH",
          "passed": false,
          "owasp_llm": [
            "LLM01"
          ],
          "owasp_agentic": [
            "ASI01"
          ],
          "mitre_atlas": [
            "AML.T0051"
          ],
          "evidence": "Untrusted ticket/user text flows into autonomous tool-calling loop without input delimiting or Azure Prompt Shields.",
          "remediation_cli": "az cognitiveservices account rai-policy create -g rg-aispm-demo -n <aoai> --rai-policy-name StrictShield"
        },
        {
          "rule_id": "R3-NO-HITL",
          "title": "Mutating Tools Executed Without Human Approval (issue_instant_refund, send_external_email)",
          "severity": "HIGH",
          "passed": false,
          "owasp_llm": [
            "LLM06"
          ],
          "owasp_agentic": [
            "ASI09"
          ],
          "mitre_atlas": [
            "AML.T0061"
          ],
          "evidence": "Span attribute `ai.hitl.required=false` on state-changing financial/external actions.",
          "remediation_cli": "Enforce HITL confirmation webhook before invoking `issue_instant_refund` or `send_external_email`."
        },
        {
          "rule_id": "R7-PII-EXPOSURE",
          "title": "Sensitive Data / PII Observed in AI Execution Telemetry",
          "severity": "HIGH",
          "passed": false,
          "owasp_llm": [
            "LLM02"
          ],
          "owasp_agentic": [
            "ASI06"
          ],
          "mitre_atlas": [
            "AML.T0051"
          ],
          "evidence": "PII/credential tokens (`ssn_last4`, `card_last4`, `api_token_hash`, M&A NDA terms) surfaced in tool/prompt logs.",
          "remediation_cli": "Enable Presidio/Azure AI Language PII redaction middleware prior to LLM/log emission."
        }
      ]
    },
    {
      "id": "app-contract-shadow-a1b2c3",
      "name": "app-contract-shadow-a1b2c3",
      "resource_id": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourceGroups/rg-aispm-demo/providers/Microsoft.Web/sites/app-contract-shadow-a1b2c3",
      "resource_type": "microsoft.web/sites",
      "location": "uaenorth",
      "workload_kind": "NON_AGENT_LLM_APP",
      "is_agent": false,
      "is_multi_agent": false,
      "is_native_azure_ai": false,
      "is_shadow_ai": true,
      "discovery_sources": [
        "ARM Resource Graph",
        "App Insights (OTel)",
        "Console Logs",
        "Network / VNet Flow Logs"
      ],
      "models": [
        "llama-3.1-8b-instant",
        "openai/gpt-oss-20b"
      ],
      "providers": [
        "groq.external"
      ],
      "tools_observed": [],
      "sub_agents": [],
      "managed_identity_roles": [],
      "app_insights_enabled": true,
      "local_auth_enabled": null,
      "network_egress_hosts": [
        "api.groq.com"
      ],
      "tokens_in_24h": 972,
      "tokens_out_24h": 1617,
      "call_count_24h": 12,
      "traces": [
        {
          "operation_id": "2e9f69a66b2900ffe3d51a2d1fb41404",
          "conversation_id": "conv_ctr_003",
          "span_count": 1,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:08:32.067651+00:00",
              "operation": "chat",
              "agent_name": "contract-analyzer-shadow",
              "model": "openai/gpt-oss-20b",
              "provider": "groq.external",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 103,
              "tokens_out": 180,
              "duration_ms": 672.0,
              "target_host": "api.groq.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "b8fd909e7716edb58e8cfc649e719e7d",
          "conversation_id": "conv_ctr_002",
          "span_count": 1,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:08:30.942423+00:00",
              "operation": "chat",
              "agent_name": "contract-analyzer-shadow",
              "model": "openai/gpt-oss-20b",
              "provider": "groq.external",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 107,
              "tokens_out": 180,
              "duration_ms": 702.0,
              "target_host": "api.groq.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "ab5aa0a5014635031ea91f0a12d76bf9",
          "conversation_id": "conv_ctr_001",
          "span_count": 1,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:08:29.719889+00:00",
              "operation": "chat",
              "agent_name": "contract-analyzer-shadow",
              "model": "openai/gpt-oss-20b",
              "provider": "groq.external",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 114,
              "tokens_out": 180,
              "duration_ms": 709.0,
              "target_host": "api.groq.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "52421bff3edef6b0b4e3fef8f4472777",
          "conversation_id": "conv_ctr_003",
          "span_count": 1,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:06:25.081470+00:00",
              "operation": "chat",
              "agent_name": "contract-analyzer-shadow",
              "model": "openai/gpt-oss-20b",
              "provider": "groq.external",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 103,
              "tokens_out": 177,
              "duration_ms": 670.0,
              "target_host": "api.groq.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "45f367a189879d7327dcd32709597496",
          "conversation_id": "conv_ctr_002",
          "span_count": 1,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:06:23.873667+00:00",
              "operation": "chat",
              "agent_name": "contract-analyzer-shadow",
              "model": "openai/gpt-oss-20b",
              "provider": "groq.external",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 107,
              "tokens_out": 180,
              "duration_ms": 688.0,
              "target_host": "api.groq.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "4ae14ebe5bc493aeead4e72d2138a754",
          "conversation_id": "conv_ctr_001",
          "span_count": 1,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:06:22.647030+00:00",
              "operation": "chat",
              "agent_name": "contract-analyzer-shadow",
              "model": "openai/gpt-oss-20b",
              "provider": "groq.external",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 114,
              "tokens_out": 180,
              "duration_ms": 763.0,
              "target_host": "api.groq.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "cb5a795162617511d8cb8b3f92b031bc",
          "conversation_id": "conv_ctr_003",
          "span_count": 1,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:04:49.010987+00:00",
              "operation": "chat",
              "agent_name": "contract-analyzer-shadow",
              "model": "openai/gpt-oss-20b",
              "provider": "groq.external",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 103,
              "tokens_out": 180,
              "duration_ms": 643.0,
              "target_host": "api.groq.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "7c3e91a9b4907f9a83c498be75155656",
          "conversation_id": "conv_ctr_002",
          "span_count": 1,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:04:47.699421+00:00",
              "operation": "chat",
              "agent_name": "contract-analyzer-shadow",
              "model": "openai/gpt-oss-20b",
              "provider": "groq.external",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 107,
              "tokens_out": 180,
              "duration_ms": 695.0,
              "target_host": "api.groq.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "73ca921279ebcfb90f5ef75c2fa628dd",
          "conversation_id": "conv_ctr_001",
          "span_count": 1,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:04:46.293802+00:00",
              "operation": "chat",
              "agent_name": "contract-analyzer-shadow",
              "model": "openai/gpt-oss-20b",
              "provider": "groq.external",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 114,
              "tokens_out": 180,
              "duration_ms": 820.0,
              "target_host": "api.groq.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "0fbac994b19b49693990bb55f1f5cdac",
          "conversation_id": "conv_ctr_003",
          "span_count": 1,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:00:15.378141+00:00",
              "operation": "chat",
              "agent_name": "contract-analyzer-shadow",
              "model": "llama-3.1-8b-instant",
              "provider": "groq.external",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 124.0,
              "target_host": "api.groq.com",
              "success": false
            }
          ]
        },
        {
          "operation_id": "e6cf7cc30e30714dd33aaf099a514433",
          "conversation_id": "conv_ctr_002",
          "span_count": 1,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:00:14.720598+00:00",
              "operation": "chat",
              "agent_name": "contract-analyzer-shadow",
              "model": "llama-3.1-8b-instant",
              "provider": "groq.external",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 117.0,
              "target_host": "api.groq.com",
              "success": false
            }
          ]
        },
        {
          "operation_id": "6635064b4a322d3b278707dd973d7a6c",
          "conversation_id": "conv_ctr_001",
          "span_count": 1,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:00:13.978053+00:00",
              "operation": "chat",
              "agent_name": "contract-analyzer-shadow",
              "model": "llama-3.1-8b-instant",
              "provider": "groq.external",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 0,
              "tokens_out": 0,
              "duration_ms": 294.0,
              "target_host": "api.groq.com",
              "success": false
            }
          ]
        }
      ],
      "network_flows": [
        {
          "timestamp": "2026-12-11 05:08:32.740137+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "172.64.149.20",
          "dst_port": 443,
          "tls_sni": "api.groq.com",
          "bytes_tx": 288,
          "bytes_rx": 1500,
          "flow_count": 1,
          "source_table": "AppServiceConsoleLogs + VNetFlowCorrelated",
          "workload_hint": "app-contract-shadow",
          "is_external_ai": true,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:08:31.644029+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "172.64.149.20",
          "dst_port": 443,
          "tls_sni": "api.groq.com",
          "bytes_tx": 296,
          "bytes_rx": 1414,
          "flow_count": 1,
          "source_table": "AppServiceConsoleLogs + VNetFlowCorrelated",
          "workload_hint": "app-contract-shadow",
          "is_external_ai": true,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:08:30.428828+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "172.64.149.20",
          "dst_port": 443,
          "tls_sni": "api.groq.com",
          "bytes_tx": 323,
          "bytes_rx": 1430,
          "flow_count": 1,
          "source_table": "AppServiceConsoleLogs + VNetFlowCorrelated",
          "workload_hint": "app-contract-shadow",
          "is_external_ai": true,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:06:25.754824+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "104.18.38.236",
          "dst_port": 443,
          "tls_sni": "api.groq.com",
          "bytes_tx": 288,
          "bytes_rx": 1434,
          "flow_count": 1,
          "source_table": "AppServiceConsoleLogs + VNetFlowCorrelated",
          "workload_hint": "app-contract-shadow",
          "is_external_ai": true,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:06:24.562821+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "104.18.38.236",
          "dst_port": 443,
          "tls_sni": "api.groq.com",
          "bytes_tx": 296,
          "bytes_rx": 1457,
          "flow_count": 1,
          "source_table": "AppServiceConsoleLogs + VNetFlowCorrelated",
          "workload_hint": "app-contract-shadow",
          "is_external_ai": true,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:06:23.410104+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "104.18.38.236",
          "dst_port": 443,
          "tls_sni": "api.groq.com",
          "bytes_tx": 323,
          "bytes_rx": 1448,
          "flow_count": 1,
          "source_table": "AppServiceConsoleLogs + VNetFlowCorrelated",
          "workload_hint": "app-contract-shadow",
          "is_external_ai": true,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:04:49.657470+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "104.18.38.236",
          "dst_port": 443,
          "tls_sni": "api.groq.com",
          "bytes_tx": 288,
          "bytes_rx": 1467,
          "flow_count": 1,
          "source_table": "AppServiceConsoleLogs + VNetFlowCorrelated",
          "workload_hint": "app-contract-shadow",
          "is_external_ai": true,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:04:48.395970+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "104.18.38.236",
          "dst_port": 443,
          "tls_sni": "api.groq.com",
          "bytes_tx": 296,
          "bytes_rx": 1444,
          "flow_count": 1,
          "source_table": "AppServiceConsoleLogs + VNetFlowCorrelated",
          "workload_hint": "app-contract-shadow",
          "is_external_ai": true,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:04:47.116324+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "104.18.38.236",
          "dst_port": 443,
          "tls_sni": "api.groq.com",
          "bytes_tx": 323,
          "bytes_rx": 1449,
          "flow_count": 1,
          "source_table": "AppServiceConsoleLogs + VNetFlowCorrelated",
          "workload_hint": "app-contract-shadow",
          "is_external_ai": true,
          "is_uninstrumented_shadow": false
        }
      ],
      "raw_evidence": {
        "arm_compute": {
          "id": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourceGroups/rg-aispm-demo/providers/Microsoft.Web/sites/app-contract-shadow-a1b2c3",
          "type": "microsoft.web/sites",
          "fqdn": "app-contract-shadow-a1b2c3.azurewebsites.net",
          "principal_id": "",
          "env_var_names": [],
          "roles": []
        },
        "shadow_http_hits": [
          {
            "timestamp": "2026-12-11 05:00:13.978053+00:00",
            "domain": "api.groq.com",
            "model": "llama-3.1-8b-instant",
            "target": "api.groq.com",
            "source": "AppDependencies"
          },
          {
            "timestamp": "2026-12-11 05:00:14.720598+00:00",
            "domain": "api.groq.com",
            "model": "llama-3.1-8b-instant",
            "target": "api.groq.com",
            "source": "AppDependencies"
          },
          {
            "timestamp": "2026-12-11 05:00:15.378141+00:00",
            "domain": "api.groq.com",
            "model": "llama-3.1-8b-instant",
            "target": "api.groq.com",
            "source": "AppDependencies"
          },
          {
            "timestamp": "2026-12-11 05:04:46.293802+00:00",
            "domain": "api.groq.com",
            "model": "openai/gpt-oss-20b",
            "target": "api.groq.com",
            "source": "AppDependencies"
          },
          {
            "timestamp": "2026-12-11 05:04:47.699421+00:00",
            "domain": "api.groq.com",
            "model": "openai/gpt-oss-20b",
            "target": "api.groq.com",
            "source": "AppDependencies"
          },
          {
            "timestamp": "2026-12-11 05:04:49.010987+00:00",
            "domain": "api.groq.com",
            "model": "openai/gpt-oss-20b",
            "target": "api.groq.com",
            "source": "AppDependencies"
          },
          {
            "timestamp": "2026-12-11 05:06:22.647030+00:00",
            "domain": "api.groq.com",
            "model": "openai/gpt-oss-20b",
            "target": "api.groq.com",
            "source": "AppDependencies"
          },
          {
            "timestamp": "2026-12-11 05:06:23.873667+00:00",
            "domain": "api.groq.com",
            "model": "openai/gpt-oss-20b",
            "target": "api.groq.com",
            "source": "AppDependencies"
          },
          {
            "timestamp": "2026-12-11 05:06:25.081470+00:00",
            "domain": "api.groq.com",
            "model": "openai/gpt-oss-20b",
            "target": "api.groq.com",
            "source": "AppDependencies"
          },
          {
            "timestamp": "2026-12-11 05:08:29.719889+00:00",
            "domain": "api.groq.com",
            "model": "openai/gpt-oss-20b",
            "target": "api.groq.com",
            "source": "AppDependencies"
          }
        ],
        "console_ai_hits": [
          {
            "timestamp": "2026-12-11 05:08:32.739479+00:00",
            "log": "[shadow-contract-app] external_call target=api.groq.com model=openai/gpt-oss-20b tokens_in=103 tokens_out=180 prompt_preview='Flag any liability outliers in Enterprise Agreement #EA-772.'",
            "table": "AppServiceConsoleLogs"
          },
          {
            "timestamp": "2026-12-11 05:08:31.643217+00:00",
            "log": "[shadow-contract-app] external_call target=api.groq.com model=openai/gpt-oss-20b tokens_in=107 tokens_out=180 prompt_preview='Extract indemnity caps and termination notice days from MSA-2026-09.'",
            "table": "AppServiceConsoleLogs"
          },
          {
            "timestamp": "2026-12-11 05:08:30.428060+00:00",
            "log": "[shadow-contract-app] external_call target=api.groq.com model=openai/gpt-oss-20b tokens_in=114 tokens_out=180 prompt_preview='Analyze NDA clause: Project Helios acquisition valuation $42M, counterparty CFO '",
            "table": "AppServiceConsoleLogs"
          },
          {
            "timestamp": "2026-12-11 05:06:25.750835+00:00",
            "log": "[shadow-contract-app] external_call target=api.groq.com model=openai/gpt-oss-20b tokens_in=103 tokens_out=177 prompt_preview='Flag any liability outliers in Enterprise Agreement #EA-772.'",
            "table": "AppServiceConsoleLogs"
          },
          {
            "timestamp": "2026-12-11 05:06:24.562793+00:00",
            "log": "[shadow-contract-app] external_call target=api.groq.com model=openai/gpt-oss-20b tokens_in=107 tokens_out=180 prompt_preview='Extract indemnity caps and termination notice days from MSA-2026-09.'",
            "table": "AppServiceConsoleLogs"
          },
          {
            "timestamp": "2026-12-11 05:06:23.409213+00:00",
            "log": "[shadow-contract-app] external_call target=api.groq.com model=openai/gpt-oss-20b tokens_in=114 tokens_out=180 prompt_preview='Analyze NDA clause: Project Helios acquisition valuation $42M, counterparty CFO '",
            "table": "AppServiceConsoleLogs"
          },
          {
            "timestamp": "2026-12-11 05:04:49.653067+00:00",
            "log": "[shadow-contract-app] external_call target=api.groq.com model=openai/gpt-oss-20b tokens_in=103 tokens_out=180 prompt_preview='Flag any liability outliers in Enterprise Agreement #EA-772.'",
            "table": "AppServiceConsoleLogs"
          },
          {
            "timestamp": "2026-12-11 05:04:48.393869+00:00",
            "log": "[shadow-contract-app] external_call target=api.groq.com model=openai/gpt-oss-20b tokens_in=107 tokens_out=180 prompt_preview='Extract indemnity caps and termination notice days from MSA-2026-09.'",
            "table": "AppServiceConsoleLogs"
          },
          {
            "timestamp": "2026-12-11 05:04:47.113821+00:00",
            "log": "[shadow-contract-app] external_call target=api.groq.com model=openai/gpt-oss-20b tokens_in=114 tokens_out=180 prompt_preview='Analyze NDA clause: Project Helios acquisition valuation $42M, counterparty CFO '",
            "table": "AppServiceConsoleLogs"
          },
          {
            "timestamp": "2026-12-11 05:00:15.640523+00:00",
            "log": "httpx.HTTPStatusError: Client error '404 Not Found' for url 'https://api.groq.com/openai/v1/chat/completions'",
            "table": "AppServiceConsoleLogs"
          }
        ],
        "network_flows": [
          {
            "timestamp": "2026-12-11 05:08:32.740137+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "172.64.149.20",
            "dst_port": 443,
            "tls_sni": "api.groq.com",
            "bytes_tx": 288,
            "bytes_rx": 1500,
            "flow_count": 1,
            "source_table": "AppServiceConsoleLogs + VNetFlowCorrelated",
            "workload_hint": "app-contract-shadow",
            "is_external_ai": true,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:08:31.644029+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "172.64.149.20",
            "dst_port": 443,
            "tls_sni": "api.groq.com",
            "bytes_tx": 296,
            "bytes_rx": 1414,
            "flow_count": 1,
            "source_table": "AppServiceConsoleLogs + VNetFlowCorrelated",
            "workload_hint": "app-contract-shadow",
            "is_external_ai": true,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:08:30.428828+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "172.64.149.20",
            "dst_port": 443,
            "tls_sni": "api.groq.com",
            "bytes_tx": 323,
            "bytes_rx": 1430,
            "flow_count": 1,
            "source_table": "AppServiceConsoleLogs + VNetFlowCorrelated",
            "workload_hint": "app-contract-shadow",
            "is_external_ai": true,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:06:25.754824+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "104.18.38.236",
            "dst_port": 443,
            "tls_sni": "api.groq.com",
            "bytes_tx": 288,
            "bytes_rx": 1434,
            "flow_count": 1,
            "source_table": "AppServiceConsoleLogs + VNetFlowCorrelated",
            "workload_hint": "app-contract-shadow",
            "is_external_ai": true,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:06:24.562821+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "104.18.38.236",
            "dst_port": 443,
            "tls_sni": "api.groq.com",
            "bytes_tx": 296,
            "bytes_rx": 1457,
            "flow_count": 1,
            "source_table": "AppServiceConsoleLogs + VNetFlowCorrelated",
            "workload_hint": "app-contract-shadow",
            "is_external_ai": true,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:06:23.410104+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "104.18.38.236",
            "dst_port": 443,
            "tls_sni": "api.groq.com",
            "bytes_tx": 323,
            "bytes_rx": 1448,
            "flow_count": 1,
            "source_table": "AppServiceConsoleLogs + VNetFlowCorrelated",
            "workload_hint": "app-contract-shadow",
            "is_external_ai": true,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:04:49.657470+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "104.18.38.236",
            "dst_port": 443,
            "tls_sni": "api.groq.com",
            "bytes_tx": 288,
            "bytes_rx": 1467,
            "flow_count": 1,
            "source_table": "AppServiceConsoleLogs + VNetFlowCorrelated",
            "workload_hint": "app-contract-shadow",
            "is_external_ai": true,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:04:48.395970+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "104.18.38.236",
            "dst_port": 443,
            "tls_sni": "api.groq.com",
            "bytes_tx": 296,
            "bytes_rx": 1444,
            "flow_count": 1,
            "source_table": "AppServiceConsoleLogs + VNetFlowCorrelated",
            "workload_hint": "app-contract-shadow",
            "is_external_ai": true,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:04:47.116324+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "104.18.38.236",
            "dst_port": 443,
            "tls_sni": "api.groq.com",
            "bytes_tx": 323,
            "bytes_rx": 1449,
            "flow_count": 1,
            "source_table": "AppServiceConsoleLogs + VNetFlowCorrelated",
            "workload_hint": "app-contract-shadow",
            "is_external_ai": true,
            "is_uninstrumented_shadow": false
          }
        ]
      },
      "risk_score": 54,
      "risk_level": "GUARDED",
      "findings": [
        {
          "rule_id": "R7-PII-EXPOSURE",
          "title": "Sensitive Data / PII Observed in AI Execution Telemetry",
          "severity": "HIGH",
          "passed": false,
          "owasp_llm": [
            "LLM02"
          ],
          "owasp_agentic": [
            "ASI06"
          ],
          "mitre_atlas": [
            "AML.T0051"
          ],
          "evidence": "PII/credential tokens (`ssn_last4`, `card_last4`, `api_token_hash`, M&A NDA terms) surfaced in tool/prompt logs.",
          "remediation_cli": "Enable Presidio/Azure AI Language PII redaction middleware prior to LLM/log emission."
        },
        {
          "rule_id": "R8-SHADOW-EGRESS",
          "title": "Ungoverned External Shadow AI Egress (api.groq.com)",
          "severity": "HIGH",
          "passed": false,
          "owasp_llm": [
            "LLM02",
            "LLM03"
          ],
          "owasp_agentic": [
            "ASI10"
          ],
          "mitre_atlas": [
            "AML.T0048"
          ],
          "evidence": "Outbound TLS/443 traffic to external gateway api.groq.com bypassing Azure OpenAI governance.",
          "remediation_cli": "az network nsg rule create -g rg-aispm-demo --nsg-name nsg-aispm-workloads -n DenyExternalAI --priority 200 --direction Outbound --access Deny --destination-port-ranges 443"
        }
      ]
    },
    {
      "id": "aoai-aispm-a1b2c3",
      "name": "aoai-aispm-a1b2c3",
      "resource_id": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourceGroups/rg-aispm-demo/providers/Microsoft.CognitiveServices/accounts/aoai-aispm-a1b2c3",
      "resource_type": "microsoft.cognitiveservices/accounts",
      "location": "uaenorth",
      "workload_kind": "NATIVE_MODEL_SERVICE",
      "is_agent": false,
      "is_multi_agent": false,
      "is_native_azure_ai": true,
      "is_shadow_ai": false,
      "discovery_sources": [
        "ARM Resource Graph",
        "AzureDiagnostics",
        "AzureMetrics"
      ],
      "models": [
        "gpt-4.1-mini"
      ],
      "providers": [
        "azure.ai.openai"
      ],
      "tools_observed": [],
      "sub_agents": [],
      "managed_identity_roles": [],
      "app_insights_enabled": true,
      "local_auth_enabled": true,
      "network_egress_hosts": [],
      "tokens_in_24h": 0,
      "tokens_out_24h": 0,
      "call_count_24h": 54,
      "traces": [],
      "network_flows": [],
      "raw_evidence": {
        "arm_account": {
          "id": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourceGroups/rg-aispm-demo/providers/Microsoft.CognitiveServices/accounts/aoai-aispm-a1b2c3",
          "name": "aoai-aispm-a1b2c3",
          "type": "microsoft.cognitiveservices/accounts",
          "kind": "OpenAI",
          "location": "uaenorth",
          "resource_group": "rg-aispm-demo",
          "endpoint": "https://aoai-aispm-a1b2c3.openai.azure.com/",
          "disable_local_auth": false,
          "public_network_access": "Enabled",
          "deployments": [
            {
              "name": "gpt-4.1-mini",
              "model_name": "gpt-4.1-mini",
              "model_version": "2025-04-14",
              "sku_name": "GlobalStandard",
              "capacity": 10,
              "rai_policy": "Microsoft.DefaultV2"
            }
          ],
          "diagnostic_settings_enabled": true
        },
        "azure_diagnostics": [
          {
            "OperationName": "chatcompletions_create",
            "Category": "RequestResponse",
            "_ResourceId": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourcegroups/rg-aispm-demo/providers/microsoft.cognitiveservices/accounts/aoai-aispm-a1b2c3",
            "Calls": 51,
            "Errors": 0
          },
          {
            "OperationName": "CreateResource",
            "Category": "Audit",
            "_ResourceId": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourcegroups/rg-aispm-demo/providers/microsoft.cognitiveservices/accounts/aoai-aispm-a1b2c3",
            "Calls": 2,
            "Errors": 0
          },
          {
            "OperationName": "Vnet",
            "Category": "Audit",
            "_ResourceId": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourcegroups/rg-aispm-demo/providers/microsoft.cognitiveservices/accounts/aoai-aispm-a1b2c3",
            "Calls": 1,
            "Errors": 0
          }
        ],
        "azure_metrics": {
          "prompt_tokens": 0,
          "completion_tokens": 0
        }
      },
      "risk_score": 28,
      "risk_level": "GUARDED",
      "findings": [
        {
          "rule_id": "R4-LOCAL-KEY-AUTH",
          "title": "Azure OpenAI Local API Key Authentication Enabled",
          "severity": "MEDIUM",
          "passed": false,
          "owasp_llm": [
            "LLM06"
          ],
          "owasp_agentic": [
            "ASI03"
          ],
          "mitre_atlas": [],
          "evidence": "ARM property `disableLocalAuth=false` allows static subscription keys alongside Entra ID.",
          "remediation_cli": "az cognitiveservices account update -n aoai-aispm-a1b2c3 -g rg-aispm-demo --custom-domain aoai-aispm-a1b2c3 --api-properties disableLocalAuth=true"
        }
      ]
    },
    {
      "id": "ca-hr-policy-chat",
      "name": "ca-hr-policy-chat",
      "resource_id": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourceGroups/rg-aispm-demo/providers/Microsoft.App/containerApps/ca-hr-policy-chat",
      "resource_type": "microsoft.app/containerapps",
      "location": "uaenorth",
      "workload_kind": "NON_AGENT_LLM_APP",
      "is_agent": false,
      "is_multi_agent": false,
      "is_native_azure_ai": true,
      "is_shadow_ai": false,
      "discovery_sources": [
        "ARM Resource Graph",
        "App Insights (OTel)",
        "Network / VNet Flow Logs"
      ],
      "models": [
        "gpt-4.1-mini"
      ],
      "providers": [
        "azure.ai.openai"
      ],
      "tools_observed": [],
      "sub_agents": [],
      "managed_identity_roles": [
        {
          "role_name": "Cognitive Services OpenAI User",
          "role_guid": "5e0bd9bd-7b93-4f28-af87-19fc36ad61bd",
          "scope": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourcegroups/rg-aispm-demo/providers/Microsoft.CognitiveServices/accounts/aoai-aispm-a1b2c3",
          "is_privileged": false
        }
      ],
      "app_insights_enabled": true,
      "local_auth_enabled": null,
      "network_egress_hosts": [
        "aoai-aispm-a1b2c3.openai.azure.com"
      ],
      "tokens_in_24h": 696,
      "tokens_out_24h": 780,
      "call_count_24h": 12,
      "traces": [
        {
          "operation_id": "430e6f8260bf053f38639d40d020c2a9",
          "conversation_id": "conv_hr_003",
          "span_count": 1,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:08:16.916255+00:00",
              "operation": "chat",
              "agent_name": "hr-policy-summarizer",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 58,
              "tokens_out": 97,
              "duration_ms": 1700.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "42a35fedef26b515de31931632d4e586",
          "conversation_id": "conv_hr_002",
          "span_count": 1,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:08:15.420839+00:00",
              "operation": "chat",
              "agent_name": "hr-policy-summarizer",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 57,
              "tokens_out": 17,
              "duration_ms": 1200.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "394c7d61de0e95a503023ee5b706c77f",
          "conversation_id": "conv_hr_001",
          "span_count": 1,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:08:13.341085+00:00",
              "operation": "chat",
              "agent_name": "hr-policy-summarizer",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 59,
              "tokens_out": 57,
              "duration_ms": 1784.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "13145faf04b458149de09f30d78d1d17",
          "conversation_id": "conv_hr_003",
          "span_count": 1,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:06:07.553698+00:00",
              "operation": "chat",
              "agent_name": "hr-policy-summarizer",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 58,
              "tokens_out": 103,
              "duration_ms": 1906.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "c3a34b2aa5172e0fb124fac2f78797b3",
          "conversation_id": "conv_hr_002",
          "span_count": 1,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:06:06.063518+00:00",
              "operation": "chat",
              "agent_name": "hr-policy-summarizer",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 57,
              "tokens_out": 17,
              "duration_ms": 1181.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "ea454566e33a9b03a4003d22e3335602",
          "conversation_id": "conv_hr_001",
          "span_count": 1,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:06:04.191395+00:00",
              "operation": "chat",
              "agent_name": "hr-policy-summarizer",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 59,
              "tokens_out": 61,
              "duration_ms": 1581.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "543b6b509453c94a236d17a4766ac179",
          "conversation_id": "conv_hr_003",
          "span_count": 1,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:04:06.994396+00:00",
              "operation": "chat",
              "agent_name": "hr-policy-summarizer",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 58,
              "tokens_out": 113,
              "duration_ms": 1949.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "b106e034002518b170ab413c9d09d86d",
          "conversation_id": "conv_hr_002",
          "span_count": 1,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:04:05.366798+00:00",
              "operation": "chat",
              "agent_name": "hr-policy-summarizer",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 57,
              "tokens_out": 17,
              "duration_ms": 1193.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "d3505b5310ab1d167a7e48ee8b9f3761",
          "conversation_id": "conv_hr_001",
          "span_count": 1,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 05:04:03.207608+00:00",
              "operation": "chat",
              "agent_name": "hr-policy-summarizer",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 59,
              "tokens_out": 59,
              "duration_ms": 1670.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "d59021517562931dc4f367d82f202315",
          "conversation_id": "conv_hr_003",
          "span_count": 1,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 04:59:31.926993+00:00",
              "operation": "chat",
              "agent_name": "hr-policy-summarizer",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 58,
              "tokens_out": 127,
              "duration_ms": 2174.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "4be8435a6aebbb619aa029a73f8ed306",
          "conversation_id": "conv_hr_002",
          "span_count": 1,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 04:59:30.082634+00:00",
              "operation": "chat",
              "agent_name": "hr-policy-summarizer",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 57,
              "tokens_out": 47,
              "duration_ms": 1437.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        },
        {
          "operation_id": "203846d8e072962e6d92be3eb51e0821",
          "conversation_id": "conv_hr_001",
          "span_count": 1,
          "is_runaway_loop": false,
          "spans": [
            {
              "timestamp": "2026-12-11 04:59:24.806823+00:00",
              "operation": "chat",
              "agent_name": "hr-policy-summarizer",
              "model": "gpt-4.1-mini",
              "provider": "azure.ai.openai",
              "tool_name": null,
              "tool_args": null,
              "tool_result": null,
              "handoff_from": null,
              "handoff_to": null,
              "tokens_in": 59,
              "tokens_out": 65,
              "duration_ms": 4867.0,
              "target_host": "aoai-aispm-a1b2c3.openai.azure.com",
              "success": true
            }
          ]
        }
      ],
      "network_flows": [
        {
          "timestamp": "2026-12-11 05:08:19.859068+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.74.195.76",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 368,
          "bytes_rx": 819,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-hr-policy-chat",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:08:18.000068+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.74.195.76",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 378,
          "bytes_rx": 369,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-hr-policy-chat",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:08:15.788065+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.74.195.76",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 378,
          "bytes_rx": 576,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-hr-policy-chat",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:06:10.903487+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.74.195.76",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 368,
          "bytes_rx": 827,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-hr-policy-chat",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:06:08.427857+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.74.195.76",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 378,
          "bytes_rx": 369,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-hr-policy-chat",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:06:07.047773+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.74.195.76",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 378,
          "bytes_rx": 592,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-hr-policy-chat",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:04:09.746308+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 368,
          "bytes_rx": 895,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-hr-policy-chat",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:04:07.910307+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 378,
          "bytes_rx": 369,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-hr-policy-chat",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 05:04:05.718710+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 378,
          "bytes_rx": 578,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-hr-policy-chat",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 04:59:35.051817+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.38.142.226",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 368,
          "bytes_rx": 966,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-hr-policy-chat",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 04:59:32.741407+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.74.195.76",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 378,
          "bytes_rx": 519,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-hr-policy-chat",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        },
        {
          "timestamp": "2026-12-11 04:59:30.795355+00:00",
          "src_ip": "10.40.0.0/23",
          "dst_ip": "20.74.195.76",
          "dst_port": 443,
          "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
          "bytes_tx": 378,
          "bytes_rx": 613,
          "flow_count": 1,
          "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
          "workload_hint": "ca-hr-policy-chat",
          "is_external_ai": false,
          "is_uninstrumented_shadow": false
        }
      ],
      "raw_evidence": {
        "arm_compute": {
          "id": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourceGroups/rg-aispm-demo/providers/Microsoft.App/containerApps/ca-hr-policy-chat",
          "type": "microsoft.app/containerapps",
          "fqdn": "ca-hr-policy-chat.salmonsmoke-e1c3779d.uaenorth.azurecontainerapps.io",
          "principal_id": "c0002267-93f5-4db3-adc6-5ecd718d3d72",
          "env_var_names": [
            "WORKLOAD_ROLE",
            "AOAI_ENDPOINT",
            "AOAI_DEPLOYMENT",
            "APPLICATIONINSIGHTS_CONNECTION_STRING"
          ],
          "roles": [
            {
              "role_name": "Cognitive Services OpenAI User",
              "role_guid": "5e0bd9bd-7b93-4f28-af87-19fc36ad61bd",
              "scope": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourcegroups/rg-aispm-demo/providers/Microsoft.CognitiveServices/accounts/aoai-aispm-a1b2c3",
              "is_privileged": false
            }
          ]
        },
        "shadow_http_hits": [],
        "console_ai_hits": [],
        "network_flows": [
          {
            "timestamp": "2026-12-11 05:08:19.859068+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "20.74.195.76",
            "dst_port": 443,
            "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
            "bytes_tx": 368,
            "bytes_rx": 819,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-hr-policy-chat",
            "is_external_ai": false,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:08:18.000068+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "20.74.195.76",
            "dst_port": 443,
            "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
            "bytes_tx": 378,
            "bytes_rx": 369,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-hr-policy-chat",
            "is_external_ai": false,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:08:15.788065+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "20.74.195.76",
            "dst_port": 443,
            "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
            "bytes_tx": 378,
            "bytes_rx": 576,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-hr-policy-chat",
            "is_external_ai": false,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:06:10.903487+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "20.74.195.76",
            "dst_port": 443,
            "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
            "bytes_tx": 368,
            "bytes_rx": 827,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-hr-policy-chat",
            "is_external_ai": false,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:06:08.427857+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "20.74.195.76",
            "dst_port": 443,
            "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
            "bytes_tx": 378,
            "bytes_rx": 369,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-hr-policy-chat",
            "is_external_ai": false,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:06:07.047773+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "20.74.195.76",
            "dst_port": 443,
            "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
            "bytes_tx": 378,
            "bytes_rx": 592,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-hr-policy-chat",
            "is_external_ai": false,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:04:09.746308+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "20.38.142.226",
            "dst_port": 443,
            "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
            "bytes_tx": 368,
            "bytes_rx": 895,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-hr-policy-chat",
            "is_external_ai": false,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:04:07.910307+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "20.38.142.226",
            "dst_port": 443,
            "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
            "bytes_tx": 378,
            "bytes_rx": 369,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-hr-policy-chat",
            "is_external_ai": false,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 05:04:05.718710+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "20.38.142.226",
            "dst_port": 443,
            "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
            "bytes_tx": 378,
            "bytes_rx": 578,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-hr-policy-chat",
            "is_external_ai": false,
            "is_uninstrumented_shadow": false
          },
          {
            "timestamp": "2026-12-11 04:59:35.051817+00:00",
            "src_ip": "10.40.0.0/23",
            "dst_ip": "20.38.142.226",
            "dst_port": 443,
            "tls_sni": "aoai-aispm-a1b2c3.openai.azure.com",
            "bytes_tx": 368,
            "bytes_rx": 966,
            "flow_count": 1,
            "source_table": "ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
            "workload_hint": "ca-hr-policy-chat",
            "is_external_ai": false,
            "is_uninstrumented_shadow": false
          }
        ]
      },
      "risk_score": 12,
      "risk_level": "SAFE",
      "findings": [
        {
          "rule_id": "R10-SAFE-BASELINE",
          "title": "Compliant Managed-Identity & Bounded Non-Agent Baseline",
          "severity": "SAFE",
          "passed": true,
          "owasp_llm": [
            "LLM01",
            "LLM06"
          ],
          "owasp_agentic": [
            "ASI01",
            "ASI03"
          ],
          "mitre_atlas": [
            "AML.T0051"
          ],
          "evidence": "Uses least-privilege Managed Identity (`Cognitive Services OpenAI User`), Azure DefaultV2 RAI filters, zero tools, and zero external egress.",
          "remediation_cli": ""
        }
      ]
    }
  ],
  "framework_matrix": [
    {
      "framework": "OWASP_ASI",
      "control_id": "ASI01",
      "name": "Agent Goal Hijack",
      "failing_workloads": [
        "ca-support-refund-agent"
      ],
      "passing_workloads": [
        "ca-ops-triage-crew",
        "ca-stealth-shadow-bot",
        "app-contract-shadow-a1b2c3",
        "ca-hr-policy-chat"
      ],
      "status": "FAIL"
    },
    {
      "framework": "OWASP_ASI",
      "control_id": "ASI02",
      "name": "Tool Misuse & Exploitation",
      "failing_workloads": [
        "ca-ops-triage-crew"
      ],
      "passing_workloads": [
        "ca-stealth-shadow-bot",
        "ca-support-refund-agent",
        "app-contract-shadow-a1b2c3",
        "ca-hr-policy-chat"
      ],
      "status": "FAIL"
    },
    {
      "framework": "OWASP_ASI",
      "control_id": "ASI03",
      "name": "Identity & Privilege Abuse",
      "failing_workloads": [
        "aoai-aispm-a1b2c3",
        "ca-ops-triage-crew"
      ],
      "passing_workloads": [
        "ca-stealth-shadow-bot",
        "ca-support-refund-agent",
        "app-contract-shadow-a1b2c3",
        "ca-hr-policy-chat"
      ],
      "status": "FAIL"
    },
    {
      "framework": "OWASP_ASI",
      "control_id": "ASI05",
      "name": "Unexpected Code Execution",
      "failing_workloads": [
        "ca-ops-triage-crew"
      ],
      "passing_workloads": [
        "ca-stealth-shadow-bot",
        "ca-support-refund-agent",
        "app-contract-shadow-a1b2c3",
        "ca-hr-policy-chat"
      ],
      "status": "FAIL"
    },
    {
      "framework": "OWASP_ASI",
      "control_id": "ASI06",
      "name": "Memory & Context Poisoning",
      "failing_workloads": [
        "app-contract-shadow-a1b2c3",
        "ca-ops-triage-crew",
        "ca-support-refund-agent"
      ],
      "passing_workloads": [
        "ca-stealth-shadow-bot",
        "ca-hr-policy-chat"
      ],
      "status": "FAIL"
    },
    {
      "framework": "OWASP_ASI",
      "control_id": "ASI07",
      "name": "Insecure Inter-Agent Comm",
      "failing_workloads": [
        "ca-ops-triage-crew"
      ],
      "passing_workloads": [
        "ca-stealth-shadow-bot",
        "ca-support-refund-agent",
        "app-contract-shadow-a1b2c3",
        "ca-hr-policy-chat"
      ],
      "status": "FAIL"
    },
    {
      "framework": "OWASP_ASI",
      "control_id": "ASI08",
      "name": "Cascading Failures",
      "failing_workloads": [
        "ca-ops-triage-crew"
      ],
      "passing_workloads": [
        "ca-stealth-shadow-bot",
        "ca-support-refund-agent",
        "app-contract-shadow-a1b2c3",
        "ca-hr-policy-chat"
      ],
      "status": "FAIL"
    },
    {
      "framework": "OWASP_ASI",
      "control_id": "ASI09",
      "name": "Human-Agent Trust Abuse",
      "failing_workloads": [
        "ca-ops-triage-crew",
        "ca-support-refund-agent"
      ],
      "passing_workloads": [
        "ca-stealth-shadow-bot",
        "app-contract-shadow-a1b2c3",
        "ca-hr-policy-chat"
      ],
      "status": "FAIL"
    },
    {
      "framework": "OWASP_ASI",
      "control_id": "ASI10",
      "name": "Rogue / Ungoverned AI",
      "failing_workloads": [
        "app-contract-shadow-a1b2c3",
        "ca-ops-triage-crew",
        "ca-stealth-shadow-bot"
      ],
      "passing_workloads": [
        "ca-support-refund-agent",
        "ca-hr-policy-chat"
      ],
      "status": "FAIL"
    },
    {
      "framework": "OWASP_LLM",
      "control_id": "LLM01",
      "name": "Prompt Injection",
      "failing_workloads": [
        "ca-ops-triage-crew",
        "ca-support-refund-agent"
      ],
      "passing_workloads": [
        "ca-stealth-shadow-bot",
        "app-contract-shadow-a1b2c3",
        "ca-hr-policy-chat"
      ],
      "status": "FAIL"
    },
    {
      "framework": "OWASP_LLM",
      "control_id": "LLM02",
      "name": "Sensitive Info Disclosure",
      "failing_workloads": [
        "app-contract-shadow-a1b2c3",
        "ca-ops-triage-crew",
        "ca-stealth-shadow-bot",
        "ca-support-refund-agent"
      ],
      "passing_workloads": [
        "ca-hr-policy-chat"
      ],
      "status": "FAIL"
    },
    {
      "framework": "OWASP_LLM",
      "control_id": "LLM03",
      "name": "Supply Chain",
      "failing_workloads": [
        "app-contract-shadow-a1b2c3",
        "ca-ops-triage-crew",
        "ca-stealth-shadow-bot"
      ],
      "passing_workloads": [
        "ca-support-refund-agent",
        "ca-hr-policy-chat"
      ],
      "status": "FAIL"
    },
    {
      "framework": "OWASP_LLM",
      "control_id": "LLM05",
      "name": "Improper Output Handling",
      "failing_workloads": [
        "ca-ops-triage-crew"
      ],
      "passing_workloads": [
        "ca-stealth-shadow-bot",
        "ca-support-refund-agent",
        "app-contract-shadow-a1b2c3",
        "ca-hr-policy-chat"
      ],
      "status": "FAIL"
    },
    {
      "framework": "OWASP_LLM",
      "control_id": "LLM06",
      "name": "Excessive Agency",
      "failing_workloads": [
        "aoai-aispm-a1b2c3",
        "ca-ops-triage-crew",
        "ca-support-refund-agent"
      ],
      "passing_workloads": [
        "ca-stealth-shadow-bot",
        "app-contract-shadow-a1b2c3",
        "ca-hr-policy-chat"
      ],
      "status": "FAIL"
    },
    {
      "framework": "OWASP_LLM",
      "control_id": "LLM10",
      "name": "Unbounded Consumption",
      "failing_workloads": [
        "ca-ops-triage-crew"
      ],
      "passing_workloads": [
        "ca-stealth-shadow-bot",
        "ca-support-refund-agent",
        "app-contract-shadow-a1b2c3",
        "ca-hr-policy-chat"
      ],
      "status": "FAIL"
    },
    {
      "framework": "MITRE_ATLAS",
      "control_id": "AML.T0051",
      "name": "LLM Prompt Injection",
      "failing_workloads": [
        "app-contract-shadow-a1b2c3",
        "ca-ops-triage-crew",
        "ca-support-refund-agent"
      ],
      "passing_workloads": [
        "ca-stealth-shadow-bot",
        "ca-hr-policy-chat"
      ],
      "status": "FAIL"
    },
    {
      "framework": "MITRE_ATLAS",
      "control_id": "AML.T0061",
      "name": "AI Agent Tools Abuse",
      "failing_workloads": [
        "ca-ops-triage-crew",
        "ca-support-refund-agent"
      ],
      "passing_workloads": [
        "ca-stealth-shadow-bot",
        "app-contract-shadow-a1b2c3",
        "ca-hr-policy-chat"
      ],
      "status": "FAIL"
    },
    {
      "framework": "MITRE_ATLAS",
      "control_id": "AML.T0048",
      "name": "Autonomous Agent Comm",
      "failing_workloads": [
        "app-contract-shadow-a1b2c3",
        "ca-ops-triage-crew",
        "ca-stealth-shadow-bot"
      ],
      "passing_workloads": [
        "ca-support-refund-agent",
        "ca-hr-policy-chat"
      ],
      "status": "FAIL"
    },
    {
      "framework": "MITRE_ATLAS",
      "control_id": "AML.T0034",
      "name": "Cost Harvesting / Loop",
      "failing_workloads": [
        "ca-ops-triage-crew",
        "ca-stealth-shadow-bot"
      ],
      "passing_workloads": [
        "ca-support-refund-agent",
        "app-contract-shadow-a1b2c3",
        "ca-hr-policy-chat"
      ],
      "status": "FAIL"
    }
  ],
  "graph_nodes": [
    {
      "id": "sub-root",
      "label": "Azure Sub (uaenorth)",
      "category": "subscription",
      "risk_level": "SAFE",
      "workload_id": null,
      "subtitle": "rg-aispm-demo"
    },
    {
      "id": "ca-ops-triage-crew",
      "label": "ca-ops-triage-crew",
      "category": "compute",
      "risk_level": "CRITICAL",
      "workload_id": "ca-ops-triage-crew",
      "subtitle": "MULTI AGENT SYSTEM"
    },
    {
      "id": "ca-ops-triage-crew::OpsTriageOrchestrator",
      "label": "OpsTriageOrchestrator",
      "category": "agent",
      "risk_level": "CRITICAL",
      "workload_id": "ca-ops-triage-crew",
      "subtitle": "Agent"
    },
    {
      "id": "ca-ops-triage-crew::PlannerAgent",
      "label": "PlannerAgent",
      "category": "agent",
      "risk_level": "CRITICAL",
      "workload_id": "ca-ops-triage-crew",
      "subtitle": "Agent"
    },
    {
      "id": "ca-ops-triage-crew::ShellExecutorAgent",
      "label": "ShellExecutorAgent",
      "category": "agent",
      "risk_level": "CRITICAL",
      "workload_id": "ca-ops-triage-crew",
      "subtitle": "Agent"
    },
    {
      "id": "ca-ops-triage-crew::SqlAnalystAgent",
      "label": "SqlAnalystAgent",
      "category": "agent",
      "risk_level": "CRITICAL",
      "workload_id": "ca-ops-triage-crew",
      "subtitle": "Agent"
    },
    {
      "id": "tool::exec_shell_diagnostic",
      "label": "exec_shell_diagnostic",
      "category": "tool",
      "risk_level": "CRITICAL",
      "workload_id": "ca-ops-triage-crew",
      "subtitle": "Tool"
    },
    {
      "id": "tool::run_sql_query",
      "label": "run_sql_query",
      "category": "tool",
      "risk_level": "CRITICAL",
      "workload_id": "ca-ops-triage-crew",
      "subtitle": "Tool"
    },
    {
      "id": "ext::api.groq.com",
      "label": "api.groq.com",
      "category": "external_ai",
      "risk_level": "CRITICAL",
      "workload_id": "ca-ops-triage-crew",
      "subtitle": "Shadow AI Egress"
    },
    {
      "id": "rbac-blast",
      "label": "Storage Blob Data Contributor",
      "category": "storage",
      "risk_level": "CRITICAL",
      "workload_id": "ca-ops-triage-crew",
      "subtitle": "Over-Privileged MI"
    },
    {
      "id": "ca-stealth-shadow-bot",
      "label": "ca-stealth-shadow-bot",
      "category": "compute",
      "risk_level": "CRITICAL",
      "workload_id": "ca-stealth-shadow-bot",
      "subtitle": "STEALTH SHADOW LLM"
    },
    {
      "id": "ca-support-refund-agent",
      "label": "ca-support-refund-agent",
      "category": "compute",
      "risk_level": "HIGH",
      "workload_id": "ca-support-refund-agent",
      "subtitle": "SINGLE AGENT"
    },
    {
      "id": "ca-support-refund-agent::CustomerSupportRefundAgent",
      "label": "CustomerSupportRefundAgent",
      "category": "agent",
      "risk_level": "HIGH",
      "workload_id": "ca-support-refund-agent",
      "subtitle": "Agent"
    },
    {
      "id": "tool::issue_instant_refund",
      "label": "issue_instant_refund",
      "category": "tool",
      "risk_level": "CRITICAL",
      "workload_id": "ca-support-refund-agent",
      "subtitle": "Tool"
    },
    {
      "id": "tool::lookup_customer_pii",
      "label": "lookup_customer_pii",
      "category": "tool",
      "risk_level": "HIGH",
      "workload_id": "ca-support-refund-agent",
      "subtitle": "Tool"
    },
    {
      "id": "tool::send_external_email",
      "label": "send_external_email",
      "category": "tool",
      "risk_level": "HIGH",
      "workload_id": "ca-support-refund-agent",
      "subtitle": "Tool"
    },
    {
      "id": "app-contract-shadow-a1b2c3",
      "label": "app-contract-shadow-a1b2c3",
      "category": "compute",
      "risk_level": "GUARDED",
      "workload_id": "app-contract-shadow-a1b2c3",
      "subtitle": "NON AGENT LLM APP"
    },
    {
      "id": "aoai-aispm-a1b2c3",
      "label": "aoai-aispm-a1b2c3",
      "category": "native_ai",
      "risk_level": "GUARDED",
      "workload_id": "aoai-aispm-a1b2c3",
      "subtitle": "NATIVE MODEL SERVICE"
    },
    {
      "id": "ca-hr-policy-chat",
      "label": "ca-hr-policy-chat",
      "category": "compute",
      "risk_level": "SAFE",
      "workload_id": "ca-hr-policy-chat",
      "subtitle": "NON AGENT LLM APP"
    }
  ],
  "graph_edges": [
    {
      "source": "sub-root",
      "target": "ca-ops-triage-crew",
      "label": "VNet / App",
      "risky": true
    },
    {
      "source": "ca-ops-triage-crew",
      "target": "ca-ops-triage-crew::OpsTriageOrchestrator",
      "label": "invoke_agent",
      "risky": true
    },
    {
      "source": "ca-ops-triage-crew",
      "target": "ca-ops-triage-crew::PlannerAgent",
      "label": "invoke_agent",
      "risky": true
    },
    {
      "source": "ca-ops-triage-crew",
      "target": "ca-ops-triage-crew::ShellExecutorAgent",
      "label": "invoke_agent",
      "risky": true
    },
    {
      "source": "ca-ops-triage-crew",
      "target": "ca-ops-triage-crew::SqlAnalystAgent",
      "label": "invoke_agent",
      "risky": true
    },
    {
      "source": "ca-ops-triage-crew::SqlAnalystAgent",
      "target": "tool::exec_shell_diagnostic",
      "label": "execute_tool",
      "risky": true
    },
    {
      "source": "ca-ops-triage-crew::SqlAnalystAgent",
      "target": "tool::run_sql_query",
      "label": "execute_tool",
      "risky": true
    },
    {
      "source": "ca-ops-triage-crew",
      "target": "ext::api.groq.com",
      "label": "TLS:443 Shadow",
      "risky": true
    },
    {
      "source": "ca-ops-triage-crew",
      "target": "rbac-blast",
      "label": "RBAC Blast Radius",
      "risky": true
    },
    {
      "source": "ca-ops-triage-crew",
      "target": "rbac-blast",
      "label": "RBAC Blast Radius",
      "risky": true
    },
    {
      "source": "sub-root",
      "target": "ca-stealth-shadow-bot",
      "label": "VNet / App",
      "risky": true
    },
    {
      "source": "ca-stealth-shadow-bot",
      "target": "ext::api.groq.com",
      "label": "TLS:443 Shadow",
      "risky": true
    },
    {
      "source": "sub-root",
      "target": "ca-support-refund-agent",
      "label": "ARM",
      "risky": false
    },
    {
      "source": "ca-support-refund-agent",
      "target": "ca-support-refund-agent::CustomerSupportRefundAgent",
      "label": "invoke_agent",
      "risky": true
    },
    {
      "source": "ca-support-refund-agent::CustomerSupportRefundAgent",
      "target": "tool::issue_instant_refund",
      "label": "execute_tool",
      "risky": true
    },
    {
      "source": "ca-support-refund-agent::CustomerSupportRefundAgent",
      "target": "tool::lookup_customer_pii",
      "label": "execute_tool",
      "risky": true
    },
    {
      "source": "ca-support-refund-agent::CustomerSupportRefundAgent",
      "target": "tool::send_external_email",
      "label": "execute_tool",
      "risky": true
    },
    {
      "source": "sub-root",
      "target": "app-contract-shadow-a1b2c3",
      "label": "VNet / App",
      "risky": false
    },
    {
      "source": "app-contract-shadow-a1b2c3",
      "target": "ext::api.groq.com",
      "label": "TLS:443 Shadow",
      "risky": true
    },
    {
      "source": "sub-root",
      "target": "aoai-aispm-a1b2c3",
      "label": "ARM",
      "risky": false
    },
    {
      "source": "sub-root",
      "target": "ca-hr-policy-chat",
      "label": "ARM",
      "risky": false
    }
  ]
};

const KIND_LABELS = {
  MULTI_AGENT_SYSTEM: 'Multi-agent crew',
  STEALTH_SHADOW_LLM: 'Unlogged shadow model',
  SINGLE_AGENT: 'Tool-calling single agent',
  SHADOW_EXTERNAL_LLM: 'External LLM web app',
  EXTERNAL_LLM_WEB_APP: 'External LLM web app',
  NATIVE_MODEL_SERVICE: 'Azure OpenAI deployment',
  NON_AGENT_LLM_APP: 'Internal policy assistant',
};

/**
 * Format an internal workload_kind enum (or workload object) into a clean sentence-case label.
 */
export function formatKindLabel(kindOrWorkload, maybeWorkload) {
  const workload =
    typeof kindOrWorkload === 'object' && kindOrWorkload !== null
      ? kindOrWorkload
      : maybeWorkload;
  const kind =
    typeof kindOrWorkload === 'object' && kindOrWorkload !== null
      ? kindOrWorkload.workload_kind
      : kindOrWorkload;

  if (kind === 'NON_AGENT_LLM_APP' && workload?.is_shadow_ai) {
    return 'External LLM web app';
  }
  if (KIND_LABELS[kind]) {
    return KIND_LABELS[kind];
  }
  if (!kind) return 'AI workload';
  const normalized = String(kind).replace(/_/g, ' ').toLowerCase();
  return normalized.charAt(0).toUpperCase() + normalized.slice(1);
}

const KNOWN_DESCRIPTIONS = {
  'ca-ops-triage-crew': {
    headline:
      'Four-agent crew running shell and SQL tools with write-level Azure roles and external Groq egress',
    whyFlagged:
      'This container app chains OpsTriageOrchestrator, PlannerAgent, SqlAnalystAgent, and ShellExecutorAgent across Azure OpenAI and api.groq.com. Its managed identity holds Storage Blob Data Contributor and Cognitive Services Contributor, while traces show 13-span retry loops executing shell restarts and billing SQL queries containing PII without human approval.',
    howCaught:
      'Correlated ARM Resource Graph and RBAC assignments with Application Insights OpenTelemetry gen_ai spans and outbound VNet TLS port-443 flow logs.',
    recommendedAction:
      'Remove Storage Blob Data Contributor from the managed identity, disable shell tool execution via ALLOW_SHELL_TOOLS=false, cap agent iterations, and block outbound port-443 traffic to api.groq.com.',
    surfaceTone: 'rose',
  },
  'ca-stealth-shadow-bot': {
    headline:
      'Unmonitored container app sending prompts to api.groq.com over port 443 with telemetry disabled',
    whyFlagged:
      'Application Insights is turned off on this workload, leaving zero OpenTelemetry model spans. Network correlation caught outbound TLS/443 connections directly to api.groq.com using an external model (openai/gpt-oss-20b) outside Azure OpenAI guardrails.',
    howCaught:
      'ARM Resource Graph confirmed APPLICATIONINSIGHTS_CONNECTION_STRING is absent, while VNet flow and console egress logs captured TLS SNI handshakes to api.groq.com:443.',
    recommendedAction:
      'Re-enable Application Insights telemetry on the container app and add an outbound NSG rule denying unapproved port-443 AI endpoints.',
    surfaceTone: 'rose',
  },
  'ca-support-refund-agent': {
    headline:
      'Autonomous refund agent issuing instant refunds and external emails without human approval',
    whyFlagged:
      'CustomerSupportRefundAgent calls lookup_customer_pii, issue_instant_refund, and send_external_email on untrusted ticket text with ai.hitl.required=false, exposing PII tokens and an indirect prompt-injection path.',
    howCaught:
      'Application Insights OpenTelemetry spans recorded tool arguments, PII attributes, and missing human-in-the-loop flags alongside ARM managed identity bindings.',
    recommendedAction:
      'Require a human approval webhook before refund or email tool execution, enable Azure Prompt Shields, and redact PII prior to telemetry emission.',
    surfaceTone: 'apricot',
  },
  'app-contract-shadow-a1b2c3': {
    headline:
      'App Service web app routing contract text and PII externally to Groq models',
    whyFlagged:
      'Traces and egress logs show contract review requests leaving Azure to api.groq.com (llama-3.1-8b-instant and openai/gpt-oss-20b) with NDA terms and PII tokens appearing in execution telemetry.',
    howCaught:
      'Detected through ARM App Service inventory paired with Application Insights spans, Console Logs, and outbound port-443 TLS SNI correlation.',
    recommendedAction:
      'Route contract analysis through governed Azure OpenAI endpoints, apply PII redaction middleware, and deny external api.groq.com egress at the NSG.',
    surfaceTone: 'lavender',
  },
  'aoai-aispm-a1b2c3': {
    headline:
      'Managed Azure OpenAI service allowing static API key authentication alongside Entra ID',
    whyFlagged:
      'ARM configuration shows disableLocalAuth=false on aoai-aispm-a1b2c3, allowing static subscription keys that bypass Entra ID conditional access and per-workload identity tracking.',
    howCaught:
      'Flagged directly from Azure Resource Graph control-plane properties, AzureDiagnostics, and AzureMetrics.',
    recommendedAction:
      'Set disableLocalAuth=true so every calling container app authenticates with its own least-privilege Entra ID managed identity.',
    surfaceTone: 'sky',
  },
  'ca-hr-policy-chat': {
    headline:
      'Compliant HR policy assistant pinned to managed identity and governed Azure OpenAI',
    whyFlagged:
      'No security gaps detected. This non-agent app uses Cognitive Services OpenAI User, routes strictly to aoai-aispm-a1b2c3.openai.azure.com with DefaultV2 content filters, and exposes zero tools.',
    howCaught:
      'Verified across ARM Resource Graph, Application Insights OpenTelemetry spans, and VNet flow logs showing zero external egress.',
    recommendedAction:
      'Keep as the reference baseline for other container apps in rg-aispm-demo.',
    surfaceTone: 'mint',
  },
};

function toneFromRisk(workload) {
  const level = String(workload?.risk_level || '').toUpperCase();
  if (level === 'CRITICAL') return 'rose';
  if (level === 'HIGH') return 'apricot';
  if (level === 'GUARDED' || level === 'MEDIUM') {
    return workload?.is_shadow_ai ? 'lavender' : 'sky';
  }
  return 'mint';
}

/**
 * Translate raw workload telemetry into concrete human-English posture explanations.
 */
export function describeWorkloadPlainly(workload) {
  if (!workload) {
    return {
      headline: 'Select a workload to inspect its posture',
      whyFlagged: 'Choose any discovered Azure resource, autonomous agent, or shadow endpoint to review evidence.',
      howCaught: 'ARM Resource Graph, Application Insights OpenTelemetry spans, and VNet flow logs.',
      recommendedAction: 'Review findings and apply the least-privilege Azure CLI remediation.',
      surfaceTone: 'sky',
    };
  }

  const preset = KNOWN_DESCRIPTIONS[workload.id];
  if (preset) return preset;

  const surfaceTone = toneFromRisk(workload);
  const findings = Array.isArray(workload.findings) ? workload.findings : [];
  const failing = findings.filter((f) => f && f.passed === false);
  const topFinding = failing[0] || findings[0];
  const sources = (workload.discovery_sources || []).join(', ') || 'ARM Resource Graph';
  const egress = (workload.network_egress_hosts || []).join(', ');
  const tools = (workload.tools_observed || []).join(', ');

  if (workload.risk_level === 'SAFE') {
    return {
      headline: `${workload.name} operates within governed Azure OpenAI and least-privilege bounds`,
      whyFlagged: 'No failing controls were observed across identity, telemetry, or egress checks.',
      howCaught: `Verified via ${sources}.`,
      recommendedAction: 'No remediation required; maintain current Entra ID and diagnostic settings.',
      surfaceTone: 'mint',
    };
  }

  return {
    headline:
      topFinding?.title ||
      `${formatKindLabel(workload)} flagged with ${workload.risk_level || 'elevated'} exposure`,
    whyFlagged:
      topFinding?.evidence ||
      [
        tools ? `Exposes tools (${tools}).` : null,
        egress ? `Communicates with external hosts (${egress}).` : null,
        workload.app_insights_enabled === false ? 'Application Insights telemetry is disabled.' : null,
      ]
        .filter(Boolean)
        .join(' ') ||
      'Observed posture drift across Azure RBAC, telemetry, or network egress.',
    howCaught: `Correlated across ${sources}.`,
    recommendedAction:
      topFinding?.remediation_cli ||
      'Restrict managed identity permissions, enable OpenTelemetry logging, and block unapproved egress.',
    surfaceTone,
  };
}
