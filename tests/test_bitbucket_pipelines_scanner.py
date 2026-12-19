from __future__ import annotations

import json

from collectors.cicd_scanner import scan_pipelines

PLANTED_OPENAI_KEY = "sk-proj-BB-PLANTED-SECRET-99887766"
PLANTED_ANTHROPIC_KEY = "sk-ant-BB-PIPE-SECRET-55443322"
PLANTED_AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
PLANTED_PROMPT = "INTERNAL_CONFIDENTIAL_PROMPT_MUST_NOT_LEAK"
PLANTED_PIPE_VALUE = "SUPER_SECRET_CUSTOM_PIPE_TOKEN_776655"
PLANTED_TENANT = "internal-bb-tenant-99"
PLANTED_STEP_SECRET = "sk-proj-STEPNAME-SECRET-11223344"
PLANTED_BROKEN_YAML_SECRET = "sk-proj-BROKEN-BB-YAML-88776655"


def _finding_ids(result: dict) -> set[str]:
    return {f["rule_id"] for f in result["findings"]}


def test_clean_bitbucket_pipeline_yml_and_yaml_discovery() -> None:
    clean_yaml = (
        "image: python:3.12\n"
        "pipelines:\n"
        "  default:\n"
        "    - step:\n"
        "        name: Lint and test\n"
        "        script:\n"
        "          - pip install -r requirements.txt\n"
        "          - pytest -q\n"
        "  branches:\n"
        "    main:\n"
        "      - step:\n"
        "          name: Build\n"
        "          script:\n"
        "            - echo ok\n"
        "  tags:\n"
        "    'v*':\n"
        "      - step:\n"
        "          name: Tag check\n"
        "          script:\n"
        "            - echo tag\n"
        "  bookmarks:\n"
        "    main:\n"
        "      - step:\n"
        "          name: Bookmark check\n"
        "          script:\n"
        "            - echo bookmark\n"
        "  custom:\n"
        "    manual-check:\n"
        "      - step:\n"
        "          name: Manual\n"
        "          script:\n"
        "            - echo manual\n"
    )

    for filename in ("bitbucket-pipelines.yml", "bitbucket-pipelines.yaml"):
        result = scan_pipelines([{"path": filename, "text": clean_yaml}])
        assert result["parse_errors"] == []
        assert result["findings"] == []
        assert len(result["pipelines"]) == 1
        p = result["pipelines"][0]
        assert p["provider"] == "bitbucket_pipelines"
        assert p["path"] == filename
        assert p["jobs"] == 5
        assert set(p["triggers"]) == {"default", "branches", "tags", "bookmarks", "custom"}
        assert p["identity"] == "unknown"
        assert p["rules"] == []
        json.dumps(result)

    # Non-root files with the same basename are ignored.
    nested = scan_pipelines([{"path": "docs/examples/bitbucket-pipelines.yml", "text": clean_yaml}])
    assert nested["pipelines"] == []
    assert nested["findings"] == []


def test_cicd1_detects_sdk_hosts_llm_cli_and_ai_pipe() -> None:
    yml = (
        "pipelines:\n"
        "  branches:\n"
        "    main:\n"
        "      - step:\n"
        "          name: AI evaluation\n"
        "          script:\n"
        "            - pip install openai langchain-openai\n"
        "            - npm install @anthropic-ai/sdk\n"
        f"            - curl https://api.openai.com/v1/chat/completions -d '{{\"prompt\":\"{PLANTED_PROMPT}\"}}'\n"
        f"            - curl https://{PLANTED_TENANT}.openai.azure.com/openai/deployments/gpt4\n"
        f"            - claude -p \"{PLANTED_PROMPT}\"\n"
        "            - codex exec \"lint\"\n"
        "            - ollama run llama3\n"
        "            - openai api chat.completions.create\n"
        "            - gemini -p \"summarize\"\n"
        "            - pipe: myorg/ai-code-review:1.2.0\n"
        "              variables:\n"
        f"                REVIEW_NOTE: \"{PLANTED_PIPE_VALUE}\"\n"
    )

    result = scan_pipelines([{"path": "bitbucket-pipelines.yml", "text": yml}])
    assert result["parse_errors"] == []
    p = result["pipelines"][0]
    assert "CICD1" in p["rules"]
    assert "CICD7" not in p["rules"]  # branches is a trusted trigger

    cicd1 = [f for f in result["findings"] if f["rule_id"] == "CICD1-PIPELINE-AI-CALL"]
    assert len(cicd1) >= 9
    assert all(f["path"] == "bitbucket-pipelines.yml" for f in cicd1)
    assert all(f["job"] == "AI evaluation" for f in cicd1)
    assert all(isinstance(f["line"], int) and f["line"] >= 1 for f in cicd1)

    signals = set(p["ai_signals"])
    assert "sdk_install:openai" in signals
    assert "sdk_install:anthropic" in signals
    assert "ai_api_host:api.openai.com" in signals
    assert "ai_api_host:*.openai.azure.com" in signals
    assert "llm_cli:claude" in signals
    assert "llm_cli:codex" in signals
    assert "llm_cli:ollama_run" in signals
    assert "llm_cli:openai_cli" in signals
    assert "llm_cli:gemini_cli" in signals
    assert any(s.startswith("ai_pipe:myorg/ai-code-review") for s in signals)

    serialized = json.dumps(result)
    assert PLANTED_PROMPT not in serialized
    assert PLANTED_TENANT not in serialized
    assert PLANTED_PIPE_VALUE not in serialized


def test_cicd2_embedded_vs_variable_ref_and_zero_secret_leak() -> None:
    yml = (
        "pipelines:\n"
        "  default:\n"
        "    - step:\n"
        f"        name: Run with {PLANTED_STEP_SECRET}\n"
        "        script:\n"
        "          - export GEMINI_API_KEY=$GEMINI_API_KEY\n"
        f"          - export OPENAI_API_KEY=\"{PLANTED_OPENAI_KEY}\"\n"
        "          - pipe: myorg/ai-helper:1.0.0\n"
        "            variables:\n"
        f"              ANTHROPIC_API_KEY: \"{PLANTED_ANTHROPIC_KEY}\"\n"
        "              COHERE_API_KEY: $COHERE_API_KEY\n"
        f"              CUSTOM_NOTE: \"{PLANTED_PIPE_VALUE}\"\n"
        "        after-script:\n"
        "          - 'curl https://api.mistral.ai/v1/models -H \"Authorization: Bearer $MISTRAL_API_KEY\"'\n"
    )

    result = scan_pipelines([{"path": "bitbucket-pipelines.yml", "text": yml}])
    assert result["parse_errors"] == []
    p = result["pipelines"][0]
    assert "CICD2" in p["rules"]
    assert {"GEMINI_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "COHERE_API_KEY", "MISTRAL_API_KEY"} <= set(
        p["secret_names"]
    )

    cicd2 = [f for f in result["findings"] if f["rule_id"] == "CICD2-AI-SECRET-IN-PIPELINE"]
    embedded = [f for f in cicd2 if f.get("embedded_secret") is True]
    refs = [f for f in cicd2 if not f.get("embedded_secret")]

    embedded_ev = " | ".join(f["evidence"] for f in embedded)
    assert "OPENAI_API_KEY" in embedded_ev
    assert "ANTHROPIC_API_KEY" in embedded_ev
    assert all(f["severity"] == "high" for f in embedded)

    refs_ev = " | ".join(f["evidence"] for f in refs)
    assert "GEMINI_API_KEY" in refs_ev
    assert "COHERE_API_KEY" in refs_ev
    assert "MISTRAL_API_KEY" in refs_ev
    assert all(f["severity"] == "medium" for f in refs)

    serialized = json.dumps(result)
    for secret in (PLANTED_OPENAI_KEY, PLANTED_ANTHROPIC_KEY, PLANTED_PIPE_VALUE, PLANTED_STEP_SECRET):
        assert secret not in serialized


def test_cicd3_model_downloads_and_ml_container_images() -> None:
    yml = (
        "image: vllm/vllm-openai:latest\n"
        "pipelines:\n"
        "  default:\n"
        "    - step:\n"
        "        name: Fetch weights\n"
        "        image:\n"
        "          name: ollama/ollama:latest\n"
        "        script:\n"
        "          - huggingface-cli download meta-llama/Llama-3-8B\n"
        "          - ollama pull llama3.2\n"
        "          - curl -LO https://models.example.com/weights/model.gguf\n"
        "          - wget https://models.example.com/weights/model.safetensors\n"
    )

    result = scan_pipelines([{"path": "bitbucket-pipelines.yml", "text": yml}])
    assert result["parse_errors"] == []
    cicd3 = [f for f in result["findings"] if f["rule_id"] == "CICD3-UNVERIFIED-MODEL-DOWNLOAD"]
    assert len(cicd3) == 6
    assert "CICD3" in result["pipelines"][0]["rules"]
    ev = " | ".join(f["evidence"] for f in cicd3)
    assert "*.gguf" in ev
    assert "*.safetensors" in ev
    assert "huggingface-cli" in ev
    assert "ollama pull" in ev


def test_cicd4_deploys_gpu_runners_parallel_and_stage_unwrapping() -> None:
    yml = (
        "pipelines:\n"
        "  branches:\n"
        "    main:\n"
        "      - parallel:\n"
        "          - step:\n"
        "              name: Train GPU\n"
        "              runs-on:\n"
        "                - self.hosted\n"
        "                - linux\n"
        "                - gpu\n"
        "              script:\n"
        "                - echo train\n"
        "          - step:\n"
        "              name: Eval GPU Size\n"
        "              size: 4x-gpu\n"
        "              script:\n"
        "                - echo eval\n"
        "      - parallel:\n"
        "          fail-fast: true\n"
        "          steps:\n"
        "            - step:\n"
        "                name: Deploy SageMaker\n"
        "                script:\n"
        "                  - aws sagemaker create-endpoint --endpoint-name demo\n"
        "      - stage:\n"
        "          name: Release\n"
        "          deployment: production\n"
        "          steps:\n"
        "            - step:\n"
        "                name: Apply Terraform\n"
        "                script:\n"
        "                  - terraform apply -auto-approve\n"
        "            - step:\n"
        "                name: Deploy K8s pipe\n"
        "                script:\n"
        "                  - pipe: atlassian/aws-eks-kubectl-run:2.4.0\n"
        "                    variables:\n"
        "                      AWS_OIDC_ROLE_ARN: $AWS_OIDC_ROLE_ARN\n"
    )

    result = scan_pipelines([{"path": "bitbucket-pipelines.yml", "text": yml}], ai_context=True)
    assert result["parse_errors"] == []
    p = result["pipelines"][0]
    assert p["jobs"] == 5
    assert "CICD4" in p["rules"]
    assert "CICD5" in p["rules"]  # no policy gate anywhere in repo
    assert "gpu_runner" in p["ai_signals"]
    assert {"aws_sagemaker", "terraform", "kubectl"} <= set(p["deploys"])

    cicd4 = [f for f in result["findings"] if f["rule_id"] == "CICD4-AI-INFRA-DEPLOY"]
    assert len(cicd4) == 5
    assert {f["job"] for f in cicd4} == {
        "Train GPU",
        "Eval GPU Size",
        "Deploy SageMaker",
        "Apply Terraform",
        "Deploy K8s pipe",
    }
    assert p["identity"] == "oidc"


def test_cicd5_policy_gates_suppress_or_flag_soft_fail() -> None:
    gate_commands = (
        "opa eval -d infra/opa -i tfplan.json data.deny",
        "opa test infra/opa",
        "conftest test tfplan.json",
        "checkov -d infra/",
        "tfsec infra/",
        "trivy config infra/",
        "kyverno apply policy/ --resource k8s/",
    )

    for cmd in gate_commands:
        yml = (
            "pipelines:\n"
            "  default:\n"
            "    - step:\n"
            "        name: Policy gate\n"
            "        script:\n"
            f"          - {cmd}\n"
            "    - step:\n"
            "        name: Deploy\n"
            "        script:\n"
            "          - terraform apply -auto-approve\n"
        )
        res = scan_pipelines([{"path": "bitbucket-pipelines.yml", "text": yml}], ai_context=True)
        assert "CICD5-MISSING-IAC-OPA-GATE" not in _finding_ids(res), f"Expected {cmd} to satisfy CICD5"

    # Enforcing policy gate pipe suppresses CICD5.
    pipe_ok = (
        "pipelines:\n"
        "  default:\n"
        "    - step:\n"
        "        name: Trivy IaC\n"
        "        script:\n"
        "          - pipe: aquasecurity/trivy-pipe:1.0.0\n"
        "            variables:\n"
        "              SCAN_TYPE: config\n"
        "    - step:\n"
        "        name: Deploy\n"
        "        script:\n"
        "          - terraform apply -auto-approve\n"
    )
    res_pipe_ok = scan_pipelines([{"path": "bitbucket-pipelines.yml", "text": pipe_ok}], ai_context=True)
    assert "CICD5-MISSING-IAC-OPA-GATE" not in _finding_ids(res_pipe_ok)

    # Trivy pipe scanning images (not config/IaC) does NOT suppress CICD5.
    pipe_img = pipe_ok.replace("SCAN_TYPE: config", "SCAN_TYPE: image")
    res_pipe_img = scan_pipelines([{"path": "bitbucket-pipelines.yml", "text": pipe_img}], ai_context=True)
    assert "CICD5-MISSING-IAC-OPA-GATE" in _finding_ids(res_pipe_img)

    # Bypassed / soft-fail policy gate keeps CICD5 firing.
    soft_fail_yml = (
        "pipelines:\n"
        "  default:\n"
        "    - step:\n"
        "        name: Soft gate\n"
        "        script:\n"
        "          - checkov -d infra/ --soft-fail\n"
        "          - kyverno test policy/ || true\n"
        "          - pipe: bridgecrewio/checkov-pipe:1.0.0\n"
        "            variables:\n"
        "              EXTRA_ARGS: \"--soft-fail\"\n"
        "    - step:\n"
        "        name: Deploy\n"
        "        script:\n"
        "          - terraform apply -auto-approve\n"
    )
    res_soft = scan_pipelines([{"path": "bitbucket-pipelines.yml", "text": soft_fail_yml}], ai_context=True)
    cicd5 = [f for f in res_soft["findings"] if f["rule_id"] == "CICD5-MISSING-IAC-OPA-GATE"]
    assert len(cicd5) == 1
    assert "non-enforcing" in cicd5[0]["evidence"].lower()


def test_cicd6_static_cloud_keys_vs_clean_oidc() -> None:
    # Negative test: clean oidc: true with no static cloud keys.
    oidc_clean = (
        "pipelines:\n"
        "  branches:\n"
        "    main:\n"
        "      - step:\n"
        "          name: Deploy via OIDC\n"
        "          oidc: true\n"
        "          script:\n"
        "            - aws sts assume-role-with-web-identity --role-arn $AWS_ROLE_ARN --web-identity-token $BITBUCKET_STEP_OIDC_TOKEN\n"
        "            - export GOOGLE_APPLICATION_CREDENTIALS=/tmp/wif-cred.json\n"
        "            - terraform apply -auto-approve\n"
    )
    res_clean = scan_pipelines([{"path": "bitbucket-pipelines.yml", "text": oidc_clean}], ai_context=True)
    assert res_clean["pipelines"][0]["identity"] == "oidc"
    assert not any(f["rule_id"].startswith("CICD6") for f in res_clean["findings"])

    # $BITBUCKET_STEP_OIDC_TOKEN referenced AFTER GOOGLE_APPLICATION_CREDENTIALS still counts as OIDC WIF.
    oidc_late = (
        "pipelines:\n"
        "  default:\n"
        "    - step:\n"
        "        name: Late OIDC token\n"
        "        script:\n"
        "          - export GOOGLE_APPLICATION_CREDENTIALS=/tmp/wif-cred.json\n"
        "          - echo $BITBUCKET_STEP_OIDC_TOKEN > /tmp/oidc.jwt\n"
    )
    res_late = scan_pipelines([{"path": "bitbucket-pipelines.yml", "text": oidc_late}])
    assert res_late["pipelines"][0]["identity"] == "oidc"
    assert not any(f["rule_id"].startswith("CICD6") for f in res_late["findings"])

    # Static cloud credentials without OIDC must trigger CICD6.
    static_yml = (
        "pipelines:\n"
        "  default:\n"
        "    - step:\n"
        "        name: Static creds\n"
        "        script:\n"
        f"          - export AWS_SECRET_ACCESS_KEY=\"{PLANTED_AWS_SECRET}\"\n"
        "          - export AZURE_CLIENT_SECRET=$AZURE_CLIENT_SECRET\n"
        "          - export GOOGLE_APPLICATION_CREDENTIALS=/secrets/sa.json\n"
        "          - pipe: atlassian/google-cloud-run-deploy:1.0.0\n"
        "            variables:\n"
        "              GCP_SA_KEY: $GCP_SA_KEY\n"
    )
    res_static = scan_pipelines([{"path": "bitbucket-pipelines.yml", "text": static_yml}])
    assert res_static["pipelines"][0]["identity"] == "long_lived_key"
    cicd6 = [f for f in res_static["findings"] if f["rule_id"] == "CICD6-LONGLIVED-CLOUD-KEY"]
    ev = " | ".join(f["evidence"] for f in cicd6)
    for key_name in ("AWS_SECRET_ACCESS_KEY", "AZURE_CLIENT_SECRET", "GOOGLE_APPLICATION_CREDENTIALS", "GCP_SA_KEY"):
        assert key_name in ev
    assert PLANTED_AWS_SECRET not in json.dumps(res_static)

    # oidc: true combined with a static secret key still flags CICD6.
    mixed_yml = (
        "pipelines:\n"
        "  default:\n"
        "    - step:\n"
        "        name: Mixed auth\n"
        "        oidc: true\n"
        "        script:\n"
        "          - export AWS_SECRET_ACCESS_KEY=$AWS_SECRET_ACCESS_KEY\n"
    )
    res_mixed = scan_pipelines([{"path": "bitbucket-pipelines.yml", "text": mixed_yml}])
    assert res_mixed["pipelines"][0]["identity"] == "long_lived_key"
    assert "CICD6-LONGLIVED-CLOUD-KEY" in _finding_ids(res_mixed)


def test_cicd7_untrusted_pull_request_ai_step_with_write_or_deploy_creds() -> None:
    pr_risky = (
        "pipelines:\n"
        "  pull-requests:\n"
        "    '**':\n"
        "      - step:\n"
        "          name: AI PR Deploy\n"
        "          oidc: true\n"
        "          deployment: staging\n"
        "          script:\n"
        f"            - claude -p \"{PLANTED_PROMPT}\"\n"
        "            - export BITBUCKET_ACCESS_TOKEN=$BITBUCKET_ACCESS_TOKEN\n"
    )
    res_risky = scan_pipelines([{"path": "bitbucket-pipelines.yml", "text": pr_risky}])
    cicd7 = [f for f in res_risky["findings"] if f["rule_id"] == "CICD7-UNTRUSTED-AI-ACTION-TRIGGER"]
    assert len(cicd7) == 1
    assert cicd7[0]["severity"] == "high"
    assert cicd7[0]["job"] == "AI PR Deploy"
    assert "pull-requests" in cicd7[0]["evidence"]
    assert PLANTED_PROMPT not in json.dumps(res_risky)

    # Read-only AI step on pull-requests without write/deploy credentials must NOT trigger CICD7.
    pr_readonly = (
        "pipelines:\n"
        "  pull-requests:\n"
        "    '**':\n"
        "      - step:\n"
        "          name: AI Lint Only\n"
        "          script:\n"
        "            - pip install openai\n"
        "            - export OPENAI_API_KEY=$OPENAI_API_KEY\n"
    )
    res_readonly = scan_pipelines([{"path": "bitbucket-pipelines.yml", "text": pr_readonly}])
    assert "CICD1" in res_readonly["pipelines"][0]["rules"]
    assert "CICD2" in res_readonly["pipelines"][0]["rules"]
    assert "CICD7-UNTRUSTED-AI-ACTION-TRIGGER" not in _finding_ids(res_readonly)


def test_yaml_anchors_definitions_steps_and_malformed_yaml_privacy() -> None:
    anchored_yml = (
        "definitions:\n"
        "  steps:\n"
        "    - step: &ai-review\n"
        "        name: Shared AI Review\n"
        "        oidc: true\n"
        "        script:\n"
        "          - pip install openai\n"
        "          - export OPENAI_API_KEY=$OPENAI_API_KEY\n"
        "    - step: &unused-step\n"
        "        name: Never Executed\n"
        "        script:\n"
        "          - ollama pull unused-model\n"
        "pipelines:\n"
        "  branches:\n"
        "    main:\n"
        "      - step: *ai-review\n"
        "  pull-requests:\n"
        "    '**':\n"
        "      - step:\n"
        "          <<: *ai-review\n"
        "          deployment: preview\n"
    )

    res = scan_pipelines([{"path": "bitbucket-pipelines.yml", "text": anchored_yml}])
    assert res["parse_errors"] == []
    p = res["pipelines"][0]
    assert p["jobs"] == 2  # unused definition step is not counted
    assert "CICD1" in p["rules"]
    assert "CICD2" in p["rules"]
    assert "CICD3" not in p["rules"]  # unused anchor must not fire
    assert "CICD7" in p["rules"]  # pull-requests reuse with OIDC + deployment fires CICD7
    assert p["identity"] == "oidc"

    # Malformed YAML must report a safe error without leaking embedded secrets.
    broken = f"pipelines:\n  default: [unclosed\n    OPENAI_API_KEY: \"{PLANTED_BROKEN_YAML_SECRET}\"\n"
    res_broken = scan_pipelines([{"path": "bitbucket-pipelines.yml", "text": broken}])
    assert len(res_broken["parse_errors"]) == 1
    assert PLANTED_BROKEN_YAML_SECRET not in json.dumps(res_broken)


def test_gitlab_gac_and_bitbucket_azure_password_emit_cicd6_with_oidc_guard() -> None:
    gl_parent = (
        "stages: [child]\n"
        "trigger_infra:\n"
        "  stage: child\n"
        "  trigger:\n"
        "    include:\n"
        "      - local: .gitlab/child-terraform.yml\n"
    )
    gl_static = (
        "tf_child_apply:\n"
        "  stage: deploy\n"
        "  variables:\n"
        '    GOOGLE_APPLICATION_CREDENTIALS: "/tmp/sa-key.json"\n'
        "  script:\n"
        "    - terraform apply -auto-approve\n"
    )
    res_gl_static = scan_pipelines(
        [
            {"path": ".gitlab-ci.yml", "text": gl_parent},
            {"path": ".gitlab/child-terraform.yml", "text": gl_static},
        ]
    )
    assert "CICD6-LONGLIVED-CLOUD-KEY" in _finding_ids(res_gl_static)

    gl_oidc = (
        "tf_wif_apply:\n"
        "  stage: deploy\n"
        "  id_tokens:\n"
        "    GITLAB_OIDC_TOKEN:\n"
        "      aud: https://sts.amazonaws.com\n"
        "  variables:\n"
        '    GOOGLE_APPLICATION_CREDENTIALS: "/tmp/wif-cred.json"\n'
        "  script:\n"
        "    - terraform apply -auto-approve\n"
    )
    res_gl_oidc = scan_pipelines([{"path": ".gitlab-ci.yml", "text": gl_oidc}])
    assert "CICD6-LONGLIVED-CLOUD-KEY" not in _finding_ids(res_gl_oidc)

    bb_azure_pw = (
        "pipelines:\n"
        "  branches:\n"
        "    main:\n"
        "      - step:\n"
        "          name: Deploy ARM\n"
        "          script:\n"
        "            - pipe: atlassian/azure-arm-deploy:1.2.0\n"
        "              variables:\n"
        "                AZURE_PASSWORD: $AZURE_SP_SECRET\n"
    )
    res_bb = scan_pipelines([{"path": "bitbucket-pipelines.yml", "text": bb_azure_pw}])
    assert "CICD6-LONGLIVED-CLOUD-KEY" in _finding_ids(res_bb)


def test_repo_scanner_and_code_cicd_sdk_catalog_parity() -> None:
    from collectors.code_cicd import _extract_manifest_sdks

    files = [
        {
            "path": "pyproject.toml",
            "text": '[project]\ndependencies = ["langfuse>=2.0", "instructor>=1.4"]\n',
        },
        {
            "path": "requirements.txt",
            "text": "strands-agents==0.1.0\n",
        },
        {
            "path": "environment.yml",
            "text": "name: gpu\ndependencies:\n  - pip:\n    - huggingface-hub\n",
        },
        {
            "path": "Dockerfile.gpu",
            "text": "FROM nvidia/cuda:12.4.1-runtime-ubuntu22.04\nRUN pip install ollama\n",
        },
    ]
    sdks = set(_extract_manifest_sdks(files))
    assert {"langfuse", "instructor", "strands-agents", "huggingface-hub", "ollama"}.issubset(sdks)
