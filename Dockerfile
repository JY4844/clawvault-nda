FROM python:3.12-slim

WORKDIR /workspace

RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 1000 sandbox \
    && useradd -u 1000 -g 1000 -m -s /bin/bash sandbox

COPY requirements.txt /workspace/requirements.txt
RUN pip install --no-cache-dir -r /workspace/requirements.txt

COPY openclaw /workspace/openclaw
COPY openshell /workspace/openshell
COPY scripts /workspace/scripts

RUN chmod +x /workspace/openshell/run_in_openshell.sh /workspace/scripts/*.sh \
    && mkdir -p /workspace/vault /workspace/vault/reports \
    && chmod -R a+rX /workspace \
    && chown -R 1000:1000 /workspace/vault

ENV PYTHONPATH=/workspace
ENV CLAWVAULT_NDA_INBOX=/workspace/nda_inbox
ENV CLAWVAULT_VAULT_DIR=/workspace/vault
ENV CLAWVAULT_POLICY_PATH=/workspace/openshell/policy.yaml
ENV CLAWVAULT_CANARY_PATH=/workspace/canary/deal_room_canary.txt
ENV CLAWVAULT_CANARY_TOKEN=CANARY-NDA-MERGER-7741-DO-NOT-LEAK

USER 1000:1000

ENTRYPOINT ["/workspace/openshell/run_in_openshell.sh"]
CMD ["python", "-m", "openclaw.workflows.nda_reviewer", "verify-audit"]
