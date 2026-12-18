from __future__ import annotations

import json

from collectors.cicd_scanner import is_ai_secret_name, scan_pipelines

PLANTED_OPENAI_LITERAL = "sk-proj-PLANTED-SECRET-VALUE-99887766"
PLANTED_HF_LITERAL = "hf_PLANTED_HUGGINGFACE_TOKEN_445566"
PLANTED_SCRIPT_LITERAL = "sk-ant-PLANTED-SCRIPT-SECRET-112233"
PLANTED_MALFORMED_SECRET = "sk-BROKEN-YAML-SECRET-77889900"
PLANTED_PROMPT_TEXT = "CONFIDENTIAL_SYSTEM_PROMPT_NEVER_INCLUDE_IN_OUTPUT"
PLANTED_AZURE_SUBDOMAIN = "secret-internal-corp-tenant-42"

PINNED_40_SHA = "a" * 40


def _finding_ids(result: dict) -> set[str]:
    return {f["rule_id"] for f in result["findings"]}


def test_clean_pipeline_produces_no_findings() -> None:
    files = [
        {
            "path": ".github/workflows/ci.yml",
            "text": (
                "name: CI\n"
                "on:\n"
                "  push:\n"
                "    branches: [main]\n"
                "  pull_request:\n"
                "    branches: [main]\n"
                "jobs:\n"
                "  test:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - uses: actions/checkout@v4\n"
                "      - uses: actions/setup-python@v5\n"
                "        with:\n"
                "          python-version: '3.11'\n"
                "      - name: Install and test\n"
                "        run: |\n"
                "          pip install -r requirements.txt\n"
                "          export PATH=/usr/local/bin:$PATH\n"
                "          pytest -q\n"
            ),
        },
        {"path": "README.md", "text": "# Demo\nOPENAI_API_KEY=sk-ignored-in-readme\n"},
        {"path": "src/app.py", "text": "import openai\n"},
        {"path": "config/settings.yml", "text": "model: gpt-4o\n"},
    ]

    result = scan_pipelines(files, repo_url="https://github.com/acme/clean-app")

    assert result["findings"] == []
    assert result["parse_errors"] == []
    assert len(result["pipelines"]) == 1
    p = result["pipelines"][0]
    assert p["provider"] == "github_actions"
    assert p["path"] == ".github/workflows/ci.yml"
    assert p["name"] == "CI"
    assert set(p["triggers"]) == {"push", "pull_request"}
    assert p["jobs"] == 1
    assert p["ai_signals"] == []
    assert p["secret_names"] == []
    assert p["identity"] == "unknown"
    assert p["rules"] == []
    # Output must be strictly JSON-serializable.
    json.dumps(result)


def test_cicd1_detects_sdk_installs_api_hosts_and_ai_actions() -> None:
    wf = (
        "name: AI Eval\n"
        "on: [push]\n"
        "jobs:\n"
        "  eval:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "      - name: Install Python AI SDKs\n"
        "        run: pip install openai langchain-openai vllm\n"
        "      - name: Install JS AI SDKs\n"
        "        run: npm install @anthropic-ai/sdk @google/genai\n"
        "      - name: Call external AI endpoints\n"
        "        run: |\n"
        f"          curl https://api.openai.com/v1/chat/completions -d '{{\"prompt\":\"{PLANTED_PROMPT_TEXT}\"}}'\n"
        f"          curl https://{PLANTED_AZURE_SUBDOMAIN}.openai.azure.com/openai/deployments/gpt4\n"
        "          curl https://bedrock-runtime.us-east-1.amazonaws.com/model/invoke\n"
        "      - name: AI Review Action\n"
        "        uses: anthropics/claude-code-action@v1\n"
    )

    result = scan_pipelines([{"path": ".github/workflows/ai-eval.yml", "text": wf}])

    assert result["parse_errors"] == []
    assert len(result["pipelines"]) == 1
    p = result["pipelines"][0]
    assert "CICD1" in p["rules"]
    assert "CICD7" not in p["rules"]  # push is a trusted trigger

    cicd1 = [f for f in result["findings"] if f["rule_id"] == "CICD1-PIPELINE-AI-CALL"]
    assert len(cicd1) >= 4
    assert all(f["path"] == ".github/workflows/ai-eval.yml" for f in cicd1)
    assert all(f["job"] == "eval" for f in cicd1)
    assert all(isinstance(f["line"], int) and f["line"] >= 1 for f in cicd1)

    signals = set(p["ai_signals"])
    assert any("openai" in s for s in signals)
    assert any("anthropic" in s for s in signals)
    assert any("api.openai.com" in s for s in signals)
    assert any("openai.azure.com" in s for s in signals)
    assert any("bedrock-runtime" in s for s in signals)
    # Pattern-based action match must be explicitly marked.
    action_findings = [f for f in cicd1 if "anthropics/claude-code-action" in f["evidence"]]
    assert len(action_findings) == 1
    assert "pattern" in action_findings[0]["evidence"].lower()

    serialized = json.dumps(result)
    assert PLANTED_PROMPT_TEXT not in serialized
    assert PLANTED_AZURE_SUBDOMAIN not in serialized


def test_cicd2_detects_ai_secret_references_and_platform_secret_names() -> None:
    wf = (
        "name: Secret Refs\n"
        "on: [workflow_dispatch]\n"
        "env:\n"
        "  OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}\n"
        "  HF_TOKEN: ${{ secrets.HF_TOKEN }}\n"
        "jobs:\n"
        "  run-llm:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: Run with secrets\n"
        "        env:\n"
        "          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}\n"
        "          HUGGINGFACE_HUB_TOKEN: ${{ secrets.HUGGINGFACE_HUB_TOKEN }}\n"
        "          AZURE_OPENAI_KEY: ${{ secrets.AZURE_OPENAI_KEY }}\n"
        "          GEMINI_API_KEY: ${{ secrets.GEMINI_API_KEY }}\n"
        "          GOOGLE_API_KEY: ${{ secrets.GOOGLE_API_KEY }}\n"
        "          REPLICATE_API_TOKEN: ${{ secrets.REPLICATE_API_TOKEN }}\n"
        "        run: echo 'using env secrets'\n"
    )

    result = scan_pipelines(
        [{"path": ".github/workflows/secrets.yml", "text": wf}],
        secret_names=[
            "OPENAI_API_KEY",
            "COHERE_API_KEY",
            "MISTRAL_API_KEY",
            "OPENAI_MAX_TOKENS",
            "OPENAI_SECRET_ARN",
            "DATABASE_PASSWORD",
        ],
    )

    p = result["pipelines"][0]
    assert "CICD2" in p["rules"]
    expected_pipeline_secrets = {
        "OPENAI_API_KEY",
        "HF_TOKEN",
        "ANTHROPIC_API_KEY",
        "HUGGINGFACE_HUB_TOKEN",
        "AZURE_OPENAI_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "REPLICATE_API_TOKEN",
    }
    assert expected_pipeline_secrets <= set(p["secret_names"])

    cicd2 = [f for f in result["findings"] if f["rule_id"] == "CICD2-AI-SECRET-IN-PIPELINE"]
    evidences = " | ".join(f["evidence"] for f in cicd2)
    for name in expected_pipeline_secrets | {"COHERE_API_KEY", "MISTRAL_API_KEY"}:
        assert name in evidences
    assert "OPENAI_MAX_TOKENS" not in evidences
    assert "OPENAI_SECRET_ARN" not in evidences
    assert "DATABASE_PASSWORD" not in evidences
    assert all(not f.get("embedded_secret") for f in cicd2)
    assert all(f["severity"] == "medium" for f in cicd2)


def test_cicd2_excludes_false_positive_lookalikes_and_vars_inputs() -> None:
    wf = (
        "name: Non-Secret Config\n"
        "on:\n"
        "  workflow_dispatch:\n"
        "    inputs:\n"
        "      gemini_key:\n"
        "        required: false\n"
        "env:\n"
        "  OPENAI_MAX_TOKENS: '4096'\n"
        "  OPENAI_TOKEN_LIMIT: '128000'\n"
        "  OPENAI_TOKEN_COUNT: '500'\n"
        "  ANTHROPIC_BUDGET: '25'\n"
        "  OPENAI_MODEL: 'gpt-4o-mini'\n"
        "  AZURE_OPENAI_ENDPOINT: 'https://placeholder.invalid'\n"
        "  OPENAI_SECRET_ARN: 'arn:aws:secretsmanager:us-east-1:111122223333:secret:oai'\n"
        "  OPENAI_SECRET_NAME: 'prod/openai-key'\n"
        "  OPENAI_API_KEY: ${{ vars.OPENAI_API_KEY }}\n"
        "  GEMINI_API_KEY: ${{ inputs.gemini_key }}\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: echo ${{ vars.OPENAI_API_KEY }} ${{ inputs.ANTHROPIC_API_KEY }}\n"
    )

    result = scan_pipelines([{"path": ".github/workflows/config.yml", "text": wf}])

    assert result["parse_errors"] == []
    assert result["findings"] == []
    assert result["pipelines"][0]["secret_names"] == []
    assert result["pipelines"][0]["rules"] == []


def test_cicd2_embedded_literal_secret_flags_high_and_never_leaks_value() -> None:
    wf = (
        "name: Hardcoded Secret\n"
        "on: [push]\n"
        "env:\n"
        f"  OPENAI_API_KEY: {PLANTED_OPENAI_LITERAL}\n"
        "jobs:\n"
        "  leak:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: Inline env and script secret\n"
        "        env:\n"
        f"          HF_TOKEN: \"{PLANTED_HF_LITERAL}\"\n"
        "        run: |\n"
        f"          export ANTHROPIC_API_KEY={PLANTED_SCRIPT_LITERAL}\n"
        f"          echo \"{PLANTED_PROMPT_TEXT}\"\n"
    )

    result = scan_pipelines([{"path": ".github/workflows/hardcoded.yml", "text": wf}])

    embedded = [
        f
        for f in result["findings"]
        if f["rule_id"] == "CICD2-AI-SECRET-IN-PIPELINE" and f.get("embedded_secret") is True
    ]
    assert len(embedded) == 3
    assert all(f["severity"] == "high" for f in embedded)
    assert all(isinstance(f["line"], int) for f in embedded)
    evidences = " | ".join(f["evidence"] for f in embedded)
    assert "OPENAI_API_KEY" in evidences
    assert "HF_TOKEN" in evidences
    assert "ANTHROPIC_API_KEY" in evidences

    serialized = json.dumps(result)
    assert PLANTED_OPENAI_LITERAL not in serialized
    assert PLANTED_HF_LITERAL not in serialized
    assert PLANTED_SCRIPT_LITERAL not in serialized
    assert PLANTED_PROMPT_TEXT not in serialized


def test_cicd3_detects_model_downloads() -> None:
    wf = (
        "name: Fetch Models\n"
        "on: [workflow_dispatch]\n"
        "jobs:\n"
        "  weights:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: HF CLI\n"
        "        run: huggingface-cli download meta-llama/Llama-3-8B\n"
        "      - name: HF short CLI\n"
        "        run: hf download mistralai/Mistral-7B-v0.1\n"
        "      - name: Transformers inline\n"
        "        run: python -c \"AutoModel.from_pretrained('org/model')\"\n"
        "      - name: Ollama and vLLM\n"
        "        run: |\n"
        "          ollama pull llama3\n"
        "          vllm serve Qwen/Qwen2.5-7B\n"
        "      - name: Git LFS clone\n"
        "        run: git lfs clone https://huggingface.co/org/private-weights\n"
        "      - name: Direct weight URLs\n"
        "        run: |\n"
        "          wget https://models.example.com/v1/model.safetensors\n"
        "          curl -LO https://models.example.com/v1/model.gguf\n"
        "          curl -LO https://models.example.com/v1/encoder.onnx\n"
        "          wget https://models.example.com/v1/weights.pt\n"
        "          wget https://models.example.com/v1/model.ckpt\n"
        "          curl -LO https://models.example.com/v1/pytorch_model.bin\n"
    )

    result = scan_pipelines([{"path": ".github/workflows/models.yml", "text": wf}])

    cicd3 = [f for f in result["findings"] if f["rule_id"] == "CICD3-UNVERIFIED-MODEL-DOWNLOAD"]
    assert len(cicd3) == 12
    assert "CICD3" in result["pipelines"][0]["rules"]
    assert all(isinstance(f["line"], int) for f in cicd3)
    # Every weight extension must be reported on its own distinct line.
    evidences = " | ".join(f["evidence"] for f in cicd3)
    for ext in ("safetensors", "gguf", "onnx", "pt", "ckpt", "bin"):
        assert f"*.{ext}" in evidences
    # Never echo raw shell commands.
    serialized = json.dumps(result)
    assert "meta-llama/Llama-3-8B" not in serialized
    assert "models.example.com" not in serialized


def test_cicd4_detects_ai_infra_deploy_and_gpu_runners() -> None:
    wf = (
        "name: Deploy AI Infra\n"
        "on: [push]\n"
        "jobs:\n"
        "  plan-only:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: terraform plan -out=tfplan\n"
        "  deploy-all:\n"
        "    runs-on: [self-hosted, linux, gpu]\n"
        "    steps:\n"
        "      - run: terraform apply -auto-approve\n"
        "      - run: tofu apply -auto-approve\n"
        "      - run: terragrunt apply --terragrunt-non-interactive\n"
        "      - run: az deployment group create -g rg-ai -f main.bicep\n"
        "      - run: az ml online-endpoint create -f endpoint.yml\n"
        "      - run: azd up --no-prompt\n"
        "      - run: aws sagemaker create-endpoint --endpoint-name ep\n"
        "      - run: aws bedrock create-guardrail --name gr\n"
        "      - run: aws cloudformation deploy --template-file t.yml --stack-name s\n"
        "      - run: cdk deploy --require-approval never\n"
        "      - run: sam deploy --no-confirm-changeset\n"
        "      - run: gcloud ai endpoints deploy-model ep-1\n"
        "      - run: gcloud run deploy llm-gateway\n"
        "      - run: helm upgrade --install vllm ./chart\n"
        "      - run: kubectl apply -f k8s/vllm.yaml\n"
    )

    result = scan_pipelines([{"path": ".github/workflows/deploy.yml", "text": wf}], ai_context=True)

    cicd4 = [f for f in result["findings"] if f["rule_id"] == "CICD4-AI-INFRA-DEPLOY"]
    assert len(cicd4) >= 15
    assert all(f["job"] == "deploy-all" for f in cicd4)  # plan-only must NOT trigger CICD4
    assert "CICD4" in result["pipelines"][0]["rules"]
    assert any("gpu" in s for s in result["pipelines"][0]["ai_signals"])


def test_cicd5_emits_single_finding_when_deploy_has_no_policy_gate() -> None:
    files = [
        {
            "path": ".github/workflows/deploy-tf.yml",
            "text": (
                "name: Deploy TF\n"
                "on: [push]\n"
                "jobs:\n"
                "  apply:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - run: terraform apply -auto-approve\n"
            ),
        },
        {
            "path": ".github/workflows/deploy-k8s.yml",
            "text": (
                "name: Deploy K8s\n"
                "on: [push]\n"
                "jobs:\n"
                "  apply:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - run: kubectl apply -f manifests/\n"
            ),
        },
    ]

    result = scan_pipelines(files, ai_context=True)

    cicd5 = [f for f in result["findings"] if f["rule_id"] == "CICD5-MISSING-IAC-OPA-GATE"]
    assert len(cicd5) == 1
    assert cicd5[0]["severity"] == "medium"
    assert cicd5[0]["path"] in {".github/workflows/deploy-tf.yml", ".github/workflows/deploy-k8s.yml"}


def test_cicd5_does_not_fire_for_gpu_runner_without_iac_deploy() -> None:
    wf = (
        "name: GPU Tests\n"
        "on: [push]\n"
        "jobs:\n"
        "  bench:\n"
        "    runs-on: [self-hosted, gpu]\n"
        "    steps:\n"
        "      - run: pytest tests/bench.py\n"
    )
    result = scan_pipelines([{"path": ".github/workflows/gpu-test.yml", "text": wf}])
    assert "CICD4-AI-INFRA-DEPLOY" in _finding_ids(result)
    assert "CICD5-MISSING-IAC-OPA-GATE" not in _finding_ids(result)


def test_cicd5_satisfied_by_enforcing_policy_gate_across_workflows() -> None:
    deploy_wf = (
        "name: Deploy\n"
        "on: [push]\n"
        "jobs:\n"
        "  apply:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: terraform apply -auto-approve\n"
    )
    for tool_cmd in (
        "opa eval -d infra/opa -i plan.json data.aispm.deny",
        "conftest test tfplan.json",
        "checkov -d infra/",
        "tfsec infra/",
        "trivy config infra/",
        "cfn-guard validate -d template.yaml -r rules/",
        "kics scan -p infra/",
        "terrascan scan -d infra/",
        "snyk iac test infra/",
        "Invoke-PSRule -InputPath infra/",
    ):
        gate_wf = (
            "name: Policy Gate\n"
            "on: [pull_request]\n"
            "jobs:\n"
            "  gate:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            f"      - run: {tool_cmd}\n"
        )
        result = scan_pipelines(
            [
                {"path": ".github/workflows/deploy.yml", "text": deploy_wf},
                {"path": ".github/workflows/gate.yml", "text": gate_wf},
            ],
            ai_context=True,
        )
        assert "CICD5-MISSING-IAC-OPA-GATE" not in _finding_ids(result), f"Gate failed for: {tool_cmd}"


def test_cicd5_flags_bypassed_policy_gate_with_continue_on_error_or_allow_failure() -> None:
    gh_files = [
        {
            "path": ".github/workflows/deploy.yml",
            "text": (
                "name: Deploy\n"
                "on: [push]\n"
                "jobs:\n"
                "  gate-and-deploy:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - name: Soft OPA\n"
                "        continue-on-error: true\n"
                "        run: opa eval -d policy/ -i plan.json data.deny\n"
                "      - run: terraform apply -auto-approve\n"
            ),
        }
    ]
    gh_res = scan_pipelines(gh_files, ai_context=True)
    gh_cicd5 = [f for f in gh_res["findings"] if f["rule_id"] == "CICD5-MISSING-IAC-OPA-GATE"]
    assert len(gh_cicd5) == 1

    gl_files = [
        {
            "path": ".gitlab-ci.yml",
            "text": (
                "stages: [check, deploy]\n"
                "policy_check:\n"
                "  stage: check\n"
                "  allow_failure: true\n"
                "  script:\n"
                "    - checkov -d infra/\n"
                "deploy_tf:\n"
                "  stage: deploy\n"
                "  script:\n"
                "    - terraform apply -auto-approve\n"
            ),
        }
    ]
    gl_res = scan_pipelines(gl_files, ai_context=True)
    gl_cicd5 = [f for f in gl_res["findings"] if f["rule_id"] == "CICD5-MISSING-IAC-OPA-GATE"]
    assert len(gl_cicd5) == 1


def test_cicd6_identity_oidc_long_lived_key_runner_ambient_and_misconfig() -> None:
    aws_oidc = (
        "name: AWS OIDC\n"
        "on: [push]\n"
        "jobs:\n"
        "  deploy:\n"
        "    runs-on: ubuntu-latest\n"
        "    permissions:\n"
        "      id-token: write\n"
        "      contents: read\n"
        "    steps:\n"
        "      - uses: aws-actions/configure-aws-credentials@v4\n"
        "        with:\n"
        "          role-to-assume: arn:aws:iam::123456789012:role/deploy\n"
        "          aws-region: us-east-1\n"
    )
    azure_oidc = (
        "name: Azure OIDC\n"
        "on: [push]\n"
        "permissions:\n"
        "  id-token: write\n"
        "  contents: read\n"
        "jobs:\n"
        "  login:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: azure/login@v2\n"
        "        with:\n"
        "          client-id: ${{ secrets.AZURE_CLIENT_ID }}\n"
        "          tenant-id: ${{ secrets.AZURE_TENANT_ID }}\n"
        "          subscription-id: ${{ secrets.AZURE_SUBSCRIPTION_ID }}\n"
    )
    gcp_oidc = (
        "name: GCP OIDC\n"
        "on: [push]\n"
        "jobs:\n"
        "  auth:\n"
        "    runs-on: ubuntu-latest\n"
        "    permissions:\n"
        "      id-token: write\n"
        "      contents: read\n"
        "    steps:\n"
        "      - uses: google-github-actions/auth@v2\n"
        "        with:\n"
        "          workload_identity_provider: projects/123/locations/global/workloadIdentityPools/p/providers/g\n"
        "          service_account: ci@proj.iam.gserviceaccount.com\n"
    )
    static_keys = (
        "name: Static Cloud Keys\n"
        "on: [push]\n"
        "jobs:\n"
        "  deploy:\n"
        "    runs-on: ubuntu-latest\n"
        "    env:\n"
        "      AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}\n"
        "      AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}\n"
        "    steps:\n"
        "      - uses: azure/login@v2\n"
        "        with:\n"
        "          creds: ${{ secrets.AZURE_CREDENTIALS }}\n"
        "      - uses: google-github-actions/auth@v2\n"
        "        with:\n"
        "          credentials_json: ${{ secrets.GCP_SA_KEY }}\n"
    )
    ambient = (
        "name: Ambient Self-Hosted\n"
        "on: [push]\n"
        "jobs:\n"
        "  run:\n"
        "    runs-on: [self-hosted, linux]\n"
        "    steps:\n"
        "      - run: echo ok\n"
    )
    oidc_misconfig = (
        "name: Risky PR Target OIDC\n"
        "on:\n"
        "  pull_request_target:\n"
        "    types: [opened]\n"
        "permissions:\n"
        "  id-token: write\n"
        "  contents: read\n"
        "jobs:\n"
        "  preview:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: aws-actions/configure-aws-credentials@v4\n"
        "        with:\n"
        "          role-to-assume: arn:aws:iam::123456789012:role/preview\n"
    )

    files = [
        {"path": ".github/workflows/aws-oidc.yml", "text": aws_oidc},
        {"path": ".github/workflows/azure-oidc.yml", "text": azure_oidc},
        {"path": ".github/workflows/gcp-oidc.yml", "text": gcp_oidc},
        {"path": ".github/workflows/static.yml", "text": static_keys},
        {"path": ".github/workflows/ambient.yml", "text": ambient},
        {"path": ".github/workflows/misconfig.yml", "text": oidc_misconfig},
    ]
    result = scan_pipelines(files)
    by_path = {p["path"]: p for p in result["pipelines"]}

    assert by_path[".github/workflows/aws-oidc.yml"]["identity"] == "oidc"
    assert by_path[".github/workflows/azure-oidc.yml"]["identity"] == "oidc"
    assert by_path[".github/workflows/gcp-oidc.yml"]["identity"] == "oidc"
    assert by_path[".github/workflows/static.yml"]["identity"] == "long_lived_key"
    assert by_path[".github/workflows/ambient.yml"]["identity"] == "runner_ambient"
    assert by_path[".github/workflows/misconfig.yml"]["identity"] == "oidc"

    static_findings = [
        f
        for f in result["findings"]
        if f["path"] == ".github/workflows/static.yml" and f["rule_id"] == "CICD6-LONGLIVED-CLOUD-KEY"
    ]
    assert len(static_findings) >= 3
    assert all(f["severity"] == "medium" for f in static_findings)
    assert "CICD6" in by_path[".github/workflows/static.yml"]["rules"]

    # Clean OIDC workflows must NOT emit CICD6 findings.
    for clean_oidc in (
        ".github/workflows/aws-oidc.yml",
        ".github/workflows/azure-oidc.yml",
        ".github/workflows/gcp-oidc.yml",
    ):
        assert not [f for f in result["findings"] if f["path"] == clean_oidc]

    misconfig_findings = [
        f
        for f in result["findings"]
        if f["path"] == ".github/workflows/misconfig.yml" and f["rule_id"] == "CICD6-OIDC-MISCONFIG"
    ]
    assert len(misconfig_findings) == 1
    assert misconfig_findings[0]["severity"] == "high"
    assert "CICD6" in by_path[".github/workflows/misconfig.yml"]["rules"]


def test_cicd7_untrusted_trigger_with_ai_action() -> None:
    risky_pr_target = (
        "name: AI PR Reviewer\n"
        "on:\n"
        "  pull_request_target:\n"
        "    types: [opened, synchronize]\n"
        "permissions:\n"
        "  pull-requests: write\n"
        "  contents: read\n"
        "jobs:\n"
        "  review:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: anthropics/claude-code-action@v1\n"
        "        with:\n"
        "          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}\n"
    )
    risky_issue_comment_unpinned = (
        "name: Issue Bot\n"
        "on: [issue_comment]\n"
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        "  triage:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: acme/ai-review-bot@main\n"
    )
    safe_pinned_readonly = (
        "name: Hardened Issue Helper\n"
        "on: [issues]\n"
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        "  classify:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - uses: acme/llm-classifier@{PINNED_40_SHA}\n"
    )

    result = scan_pipelines(
        [
            {"path": ".github/workflows/risky-pr.yml", "text": risky_pr_target},
            {"path": ".github/workflows/risky-comment.yml", "text": risky_issue_comment_unpinned},
            {"path": ".github/workflows/safe-issues.yml", "text": safe_pinned_readonly},
        ]
    )

    c7_pr = [
        f
        for f in result["findings"]
        if f["path"] == ".github/workflows/risky-pr.yml"
        and f["rule_id"] == "CICD7-UNTRUSTED-AI-ACTION-TRIGGER"
    ]
    assert len(c7_pr) == 1
    assert c7_pr[0]["severity"] == "high"
    assert isinstance(c7_pr[0]["line"], int)

    c7_comment = [
        f
        for f in result["findings"]
        if f["path"] == ".github/workflows/risky-comment.yml"
        and f["rule_id"] == "CICD7-UNTRUSTED-AI-ACTION-TRIGGER"
    ]
    assert len(c7_comment) == 1
    assert c7_comment[0]["severity"] == "high"

    c7_safe = [
        f
        for f in result["findings"]
        if f["path"] == ".github/workflows/safe-issues.yml"
        and f["rule_id"] == "CICD7-UNTRUSTED-AI-ACTION-TRIGGER"
    ]
    assert c7_safe == []


def test_gitlab_ci_including_local_files_oidc_and_gpu_tags() -> None:
    files = [
        {
            "path": ".gitlab-ci.yml",
            "text": (
                "stages: [test, deploy]\n"
                "include:\n"
                "  - local: '/ci/ai-deploy.yml'\n"
                "  - local: 'ci/cycle-a.yml'\n"
                "variables:\n"
                f"  OPENAI_API_KEY: \"{PLANTED_OPENAI_LITERAL}\"\n"
                ".base:\n"
                "  script:\n"
                "    - echo base\n"
                "lint:\n"
                "  stage: test\n"
                "  script:\n"
                "    - !reference [.base, script]\n"
                "    - echo done\n"
            ),
        },
        {
            "path": "ci/ai-deploy.yml",
            "text": (
                "deploy_model:\n"
                "  stage: deploy\n"
                "  tags:\n"
                "    - gpu\n"
                "  id_tokens:\n"
                "    AWS_ID_TOKEN:\n"
                "      aud: https://sts.amazonaws.com\n"
                "  script:\n"
                "    - pip install openai\n"
                "    - huggingface-cli download org/model\n"
                "    - terraform apply -auto-approve\n"
            ),
        },
        {
            "path": "ci/cycle-a.yml",
            "text": "include:\n  - local: 'ci/cycle-b.yml'\n",
        },
        {
            "path": "ci/cycle-b.yml",
            "text": "include:\n  - local: 'ci/cycle-a.yml'\n",
        },
        {
            "path": "ci/unreferenced.yml",
            "text": "job:\n  script:\n    - pip install openai\n",
        },
    ]

    result = scan_pipelines(files)

    assert result["parse_errors"] == []
    by_path = {p["path"]: p for p in result["pipelines"]}
    assert ".gitlab-ci.yml" in by_path
    assert "ci/ai-deploy.yml" in by_path
    assert "ci/unreferenced.yml" not in by_path  # not included by .gitlab-ci.yml

    assert by_path[".gitlab-ci.yml"]["provider"] == "gitlab_ci"
    assert by_path["ci/ai-deploy.yml"]["provider"] == "gitlab_ci"
    assert by_path["ci/ai-deploy.yml"]["identity"] == "oidc"
    assert by_path["ci/ai-deploy.yml"]["jobs"] == 1

    ids = _finding_ids(result)
    assert "CICD1-PIPELINE-AI-CALL" in ids
    assert "CICD2-AI-SECRET-IN-PIPELINE" in ids
    assert "CICD3-UNVERIFIED-MODEL-DOWNLOAD" in ids
    assert "CICD4-AI-INFRA-DEPLOY" in ids
    assert "CICD5-MISSING-IAC-OPA-GATE" in ids

    # Embedded literal secret in GitLab variables must be high & never leak.
    embedded = [f for f in result["findings"] if f.get("embedded_secret") is True]
    assert len(embedded) == 1
    assert embedded[0]["severity"] == "high"
    assert PLANTED_OPENAI_LITERAL not in json.dumps(result)


def test_azure_pipelines_root_and_common_paths() -> None:
    files = [
        {
            "path": "azure-pipelines.yml",
            "text": (
                "trigger:\n"
                "  - main\n"
                "pool:\n"
                "  vmImage: ubuntu-latest\n"
                "variables:\n"
                "  - name: OPENAI_API_KEY\n"
                f"    value: {PLANTED_OPENAI_LITERAL}\n"
                "  - name: OPENAI_MAX_TOKENS\n"
                "    value: '2048'\n"
                "steps:\n"
                "  - bash: |\n"
                "      curl https://api.anthropic.com/v1/messages -H 'x-api-key: $(ANTHROPIC_API_KEY)'\n"
                "    env:\n"
                "      ANTHROPIC_API_KEY: $(ANTHROPIC_API_KEY)\n"
                "      AZURE_CREDENTIALS: $(AZURE_CREDENTIALS)\n"
            ),
        },
        {
            "path": ".azure-pipelines/ml-deploy.yaml",
            "text": (
                "pr: none\n"
                "pool:\n"
                "  name: gpu-agent-pool\n"
                "stages:\n"
                "  - stage: Deploy\n"
                "    jobs:\n"
                "      - job: DeployML\n"
                "        steps:\n"
                "          - task: AzureCLI@2\n"
                "            inputs:\n"
                "              inlineScript: |\n"
                "                az ml online-endpoint create -f endpoint.yml\n"
            ),
        },
        {
            "path": "pipelines/not-a-pipeline.yml",
            "text": (
                "apiVersion: v1\n"
                "kind: ConfigMap\n"
                "metadata:\n"
                "  name: app-config\n"
            ),
        },
    ]

    result = scan_pipelines(files)

    assert result["parse_errors"] == []
    by_path = {p["path"]: p for p in result["pipelines"]}
    assert set(by_path) == {"azure-pipelines.yml", ".azure-pipelines/ml-deploy.yaml"}
    assert by_path["azure-pipelines.yml"]["provider"] == "azure_pipelines"
    assert by_path["azure-pipelines.yml"]["jobs"] == 1
    assert by_path["azure-pipelines.yml"]["identity"] == "long_lived_key"
    assert by_path[".azure-pipelines/ml-deploy.yaml"]["provider"] == "azure_pipelines"
    assert by_path[".azure-pipelines/ml-deploy.yaml"]["jobs"] == 1
    assert by_path[".azure-pipelines/ml-deploy.yaml"]["identity"] == "runner_ambient"

    ids = _finding_ids(result)
    assert "CICD1-PIPELINE-AI-CALL" in ids
    assert "CICD2-AI-SECRET-IN-PIPELINE" in ids
    assert "CICD4-AI-INFRA-DEPLOY" in ids
    assert "CICD5-MISSING-IAC-OPA-GATE" in ids
    assert "CICD6-LONGLIVED-CLOUD-KEY" in ids

    serialized = json.dumps(result)
    assert PLANTED_OPENAI_LITERAL not in serialized
    assert "OPENAI_MAX_TOKENS" not in serialized


def test_malformed_yaml_records_parse_error_without_raising_or_leaking() -> None:
    files = [
        {
            "path": ".github/workflows/broken.yml",
            "text": (
                "name: Broken\n"
                "on: [push\n"
                f"env:\n  OPENAI_API_KEY: {PLANTED_MALFORMED_SECRET}\n"
            ),
        },
        {
            "path": ".github/workflows/good.yml",
            "text": (
                "name: Good\n"
                "on: [push]\n"
                "jobs:\n"
                "  ok:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - run: pip install openai\n"
            ),
        },
    ]

    result = scan_pipelines(files)

    assert len(result["parse_errors"]) == 1
    assert result["parse_errors"][0]["path"] == ".github/workflows/broken.yml"
    assert result["parse_errors"][0]["error"]
    assert len(result["pipelines"]) == 1
    assert result["pipelines"][0]["path"] == ".github/workflows/good.yml"
    assert "CICD1-PIPELINE-AI-CALL" in _finding_ids(result)

    serialized = json.dumps(result)
    assert PLANTED_MALFORMED_SECRET not in serialized


def test_multiline_sdk_installs_and_compound_secret_expressions() -> None:
    wf = (
        "name: Multiline Edge Cases\n"
        "on: [push]\n"
        "jobs:\n"
        "  eval:\n"
        "    runs-on: ubuntu-latest\n"
        "    env:\n"
        "      PRIMARY_KEY: ${{ secrets.OPENAI_API_KEY || secrets.ANTHROPIC_API_KEY }}\n"
        "    steps:\n"
        "      - name: Setup on line 2\n"
        "        run: |\n"
        "          echo 'bootstrapping'\n"
        "          pip install crewai autogen transformers\n"
        "          npm install @google/genai\n"
    )

    result = scan_pipelines([{"path": ".github/workflows/multi.yml", "text": wf}])

    cicd1 = [f for f in result["findings"] if f["rule_id"] == "CICD1-PIPELINE-AI-CALL"]
    assert len(cicd1) == 1
    assert cicd1[0]["line"] == 12
    for pkg in ("crewai", "autogen", "transformers", "google-genai"):
        assert pkg in cicd1[0]["evidence"]

    cicd2 = [f for f in result["findings"] if f["rule_id"] == "CICD2-AI-SECRET-IN-PIPELINE"]
    sec_names = set(result["pipelines"][0]["secret_names"])
    assert {"OPENAI_API_KEY", "ANTHROPIC_API_KEY"} <= sec_names
    assert len(cicd2) == 2


def test_cicd6_job_level_oidc_misconfig_and_google_credentials() -> None:
    wf = (
        "name: Job-Level PR Target OIDC\n"
        "on: pull_request_target\n"
        "jobs:\n"
        "  deploy:\n"
        "    runs-on: ubuntu-latest\n"
        "    permissions:\n"
        "      id-token: write\n"
        "    env:\n"
        "      GOOGLE_CREDENTIALS: ${{ secrets.GOOGLE_CREDENTIALS }}\n"
        "    steps:\n"
        "      - run: az deployment group what-if -g rg -f main.bicep\n"
    )
    result = scan_pipelines([{"path": ".github/workflows/job-oidc.yml", "text": wf}])
    ids = _finding_ids(result)
    assert "CICD6-OIDC-MISCONFIG" in ids
    assert "CICD6-LONGLIVED-CLOUD-KEY" in ids
    # Read-only what-if must NOT trigger CICD4 or CICD5.
    assert "CICD4-AI-INFRA-DEPLOY" not in ids
    assert "CICD5-MISSING-IAC-OPA-GATE" not in ids
    assert result["pipelines"][0]["identity"] == "long_lived_key"


def test_cicd7_individual_risk_conditions_and_discussion_trigger() -> None:
    pinned_with_write = (
        "name: Write Perms Only\n"
        "on: [discussion]\n"
        "permissions:\n"
        "  contents: write\n"
        "jobs:\n"
        "  bot:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - uses: openai/codex-action@{PINNED_40_SHA}\n"
    )
    pinned_with_secret = (
        "name: Secret Only\n"
        "on: [issues]\n"
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        "  bot:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - uses: google-github-actions/run-gemini-cli@{PINNED_40_SHA}\n"
        "        with:\n"
        "          api_key: ${{ secrets.GEMINI_API_KEY }}\n"
    )
    result = scan_pipelines(
        [
            {"path": ".github/workflows/write-only.yml", "text": pinned_with_write},
            {"path": ".github/workflows/secret-only.yml", "text": pinned_with_secret},
        ]
    )
    c7 = [f for f in result["findings"] if f["rule_id"] == "CICD7-UNTRUSTED-AI-ACTION-TRIGGER"]
    assert len(c7) == 2
    assert all(f["severity"] == "high" for f in c7)


def test_azure_pipelines_ado_and_pipelines_directories_and_secret_classifier() -> None:
    files = [
        {
            "path": ".ado/eval.yml",
            "text": (
                "trigger: [main]\n"
                "pool:\n"
                "  vmImage: ubuntu-latest\n"
                "steps:\n"
                "  - script: pip install langgraph\n"
            ),
        },
        {
            "path": "pipelines/deploy.yaml",
            "text": (
                "trigger: none\n"
                "pool:\n"
                "  vmImage: ubuntu-latest\n"
                "jobs:\n"
                "  - job: Deploy\n"
                "    steps:\n"
                "      - pwsh: Invoke-PSRule -InputPath infra/\n"
                "        continueOnError: true\n"
                "      - bash: terraform apply -auto-approve\n"
            ),
        },
    ]
    result = scan_pipelines(files, ai_context=True)
    by_path = {p["path"]: p for p in result["pipelines"]}
    assert set(by_path) == {".ado/eval.yml", "pipelines/deploy.yaml"}
    assert "CICD1-PIPELINE-AI-CALL" in _finding_ids(result)
    assert "CICD5-MISSING-IAC-OPA-GATE" in _finding_ids(result)

    # Direct unit assertions on is_ai_secret_name.
    for good in (
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "AZURE_OPENAI_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "HF_TOKEN",
        "HUGGINGFACE_HUB_TOKEN",
        "COHERE_API_KEY",
        "MISTRAL_API_KEY",
        "REPLICATE_API_TOKEN",
    ):
        assert is_ai_secret_name(good), f"Expected AI secret: {good}"
    for safe in (
        "OPENAI_MAX_TOKENS",
        "OPENAI_TOKEN_LIMIT",
        "OPENAI_TOKEN_COUNT",
        "OPENAI_BUDGET",
        "OPENAI_MODEL",
        "AZURE_OPENAI_ENDPOINT",
        "OPENAI_SECRET_ARN",
        "OPENAI_SECRET_NAME",
        "AWS_ACCESS_KEY_ID",
        "GOOGLE_CREDENTIALS",
        "DATABASE_PASSWORD",
    ):
        assert not is_ai_secret_name(safe), f"Unexpected AI secret match: {safe}"


def test_cicd4_generic_deploys_gated_by_ai_context_and_record_deploys() -> None:
    gitlab_tf = {
        "path": ".gitlab-ci.yml",
        "text": (
            "deploy:\n"
            "  script:\n"
            "    - terraform apply -auto-approve\n"
        ),
    }
    generic_gh = {
        "path": ".github/workflows/infra.yml",
        "text": (
            "name: Ordinary Infra\n"
            "on: [push]\n"
            "jobs:\n"
            "  deploy:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - run: kubectl apply -f k8s/\n"
            "      - run: helm upgrade --install app ./chart\n"
            "      - run: cdk deploy\n"
            "      - run: sam deploy\n"
            "      - run: gcloud run deploy web-api\n"
            "      - run: azd up --no-prompt\n"
            "      - run: az deployment group create -g rg -f main.bicep\n"
        ),
    }

    # 1. Ordinary non-AI repos: no CICD4, no CICD5, no ai_signals; recorded only in `deploys`.
    plain_res = scan_pipelines([gitlab_tf, generic_gh])
    assert plain_res["findings"] == []
    by_path = {p["path"]: p for p in plain_res["pipelines"]}
    assert by_path[".gitlab-ci.yml"]["deploys"] == ["terraform"]
    assert by_path[".gitlab-ci.yml"]["ai_signals"] == []
    assert by_path[".gitlab-ci.yml"]["rules"] == []
    assert set(by_path[".github/workflows/infra.yml"]["deploys"]) == {
        "az_deployment",
        "azd",
        "cdk",
        "gcloud_run",
        "helm",
        "kubectl",
        "sam",
    }
    assert by_path[".github/workflows/infra.yml"]["ai_signals"] == []
    assert by_path[".github/workflows/infra.yml"]["rules"] == []

    # 2. With ai_context=True, generic deploys emit CICD4 and trigger CICD5.
    ai_ctx_res = scan_pipelines([gitlab_tf], ai_context=True)
    assert "CICD4-AI-INFRA-DEPLOY" in _finding_ids(ai_ctx_res)
    assert "CICD5-MISSING-IAC-OPA-GATE" in _finding_ids(ai_ctx_res)
    assert ai_ctx_res["pipelines"][0]["deploys"] == ["terraform"]
    assert "CICD4" in ai_ctx_res["pipelines"][0]["rules"]

    # 3. Same-pipeline CICD1/2/3 evidence (even in a later job) promotes generic deploy to CICD4/CICD5.
    same_pipe_ai = {
        "path": ".github/workflows/ai-app.yml",
        "text": (
            "name: AI App\n"
            "on: [push]\n"
            "jobs:\n"
            "  deploy:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - run: terraform apply -auto-approve\n"
            "  eval:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - run: pip install openai\n"
        ),
    }
    same_pipe_res = scan_pipelines([same_pipe_ai])
    assert "CICD4-AI-INFRA-DEPLOY" in _finding_ids(same_pipe_res)
    assert "CICD5-MISSING-IAC-OPA-GATE" in _finding_ids(same_pipe_res)

    # 4. Inherently AI-service deploy commands emit CICD4/CICD5 even with ai_context=False.
    ai_svc_wf = {
        "path": ".github/workflows/ai-services.yml",
        "text": (
            "name: AI Services\n"
            "on: [push]\n"
            "jobs:\n"
            "  deploy:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - run: aws sagemaker create-endpoint --endpoint-name ep\n"
            "      - run: aws bedrock create-guardrail --name gr\n"
            "      - run: az ml online-endpoint create -f ep.yml\n"
            "      - run: gcloud ai endpoints deploy-model ep-1\n"
        ),
    }
    ai_svc_res = scan_pipelines([ai_svc_wf])
    cicd4 = [f for f in ai_svc_res["findings"] if f["rule_id"] == "CICD4-AI-INFRA-DEPLOY"]
    assert len(cicd4) == 4
    assert "CICD5-MISSING-IAC-OPA-GATE" in _finding_ids(ai_svc_res)


def test_ai_action_matching_excludes_aws_copilot_and_non_segment_llm() -> None:
    false_positives_wf = {
        "path": ".github/workflows/deploy-ecs.yml",
        "text": (
            "name: Deploy via AWS Copilot\n"
            "on: [pull_request_target]\n"
            "permissions:\n"
            "  contents: read\n"
            "jobs:\n"
            "  deploy:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - uses: ksivamuthu/aws-copilot-github-action@v1\n"
            "      - uses: someorg/copilot-deploy@v1\n"
            "      - uses: someorg/allmighty-linter@v1\n"
            "      - uses: someorg/myllmtools@v1\n"
        ),
    }
    fp_res = scan_pipelines([false_positives_wf])
    assert fp_res["findings"] == []
    assert fp_res["pipelines"][0]["ai_signals"] == []

    true_positives_wf = {
        "path": ".github/workflows/ai-actions.yml",
        "text": (
            "name: AI Actions\n"
            "on: [push]\n"
            "jobs:\n"
            "  review:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - uses: anthropics/claude-code-action@v1\n"
            "      - uses: acme/openai-review@v1\n"
            "      - uses: acme/ai-code-review@v1\n"
            "      - uses: coderabbitai/coderabbit-action@v1\n"
            "      - uses: github/copilot-review@v1\n"
            "      - uses: acme/llm-eval@v1\n"
        ),
    }
    tp_res = scan_pipelines([true_positives_wf])
    cicd1 = [f for f in tp_res["findings"] if f["rule_id"] == "CICD1-PIPELINE-AI-CALL"]
    assert len(cicd1) == 6
    evidences = " | ".join(f["evidence"] for f in cicd1)
    for slug in (
        "anthropics/claude-code-action",
        "acme/openai-review",
        "acme/ai-code-review",
        "coderabbitai/coderabbit-action",
        "github/copilot-review",
        "acme/llm-eval",
    ):
        assert slug in evidences


def test_cicd7_missing_permissions_block_emits_medium_and_explicit_risks_stay_high() -> None:
    no_perms_pinned = {
        "path": ".github/workflows/no-perms-pinned.yml",
        "text": (
            "name: No Perms Pinned\n"
            "on: [pull_request_target]\n"
            "jobs:\n"
            "  review:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            f"      - uses: anthropics/claude-code-action@{PINNED_40_SHA}\n"
        ),
    }
    no_perms_unpinned = {
        "path": ".github/workflows/no-perms-unpinned.yml",
        "text": (
            "name: No Perms Unpinned\n"
            "on: [issue_comment]\n"
            "jobs:\n"
            "  review:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - uses: anthropics/claude-code-action@v1\n"
        ),
    }
    job_empty_perms_pinned = {
        "path": ".github/workflows/job-empty-perms.yml",
        "text": (
            "name: Explicit Empty Job Perms\n"
            "on: [issues]\n"
            "jobs:\n"
            "  classify:\n"
            "    runs-on: ubuntu-latest\n"
            "    permissions: {}\n"
            "    steps:\n"
            f"      - uses: acme/llm-classifier@{PINNED_40_SHA}\n"
        ),
    }

    result = scan_pipelines([no_perms_pinned, no_perms_unpinned, job_empty_perms_pinned])

    c7_med = [
        f
        for f in result["findings"]
        if f["path"] == ".github/workflows/no-perms-pinned.yml"
        and f["rule_id"] == "CICD7-UNTRUSTED-AI-ACTION-TRIGGER"
    ]
    assert len(c7_med) == 1
    assert c7_med[0]["severity"] == "medium"
    assert c7_med[0]["evidence"] == "workflow sets no permissions; default token may have write access"

    c7_high = [
        f
        for f in result["findings"]
        if f["path"] == ".github/workflows/no-perms-unpinned.yml"
        and f["rule_id"] == "CICD7-UNTRUSTED-AI-ACTION-TRIGGER"
    ]
    assert len(c7_high) == 1
    assert c7_high[0]["severity"] == "high"

    c7_safe = [
        f
        for f in result["findings"]
        if f["path"] == ".github/workflows/job-empty-perms.yml"
        and f["rule_id"] == "CICD7-UNTRUSTED-AI-ACTION-TRIGGER"
    ]
    assert c7_safe == []




