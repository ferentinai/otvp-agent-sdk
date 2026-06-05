#!/usr/bin/env python3
"""
OTVP Reference Agent: AWS Encryption at Rest (LIVE)

Scans real AWS resources (RDS, S3, EBS) and produces a signed Trust Envelope.

Usage:
    export AWS_PROFILE=otvp-test
    export AWS_DEFAULT_REGION=us-east-2
    python run_agent.py

    # Or specify region:
    python run_agent.py --region us-east-2
"""
from __future__ import annotations

import logging
import sys
import os

# Allow running from the SDK root
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import boto3
from otvp_agent import Agent, AgentConfig, Domain, Evidence, KeyPair
from otvp_agent.agents import BooleanEvaluator, Collector, CollectionContext
from otvp_agent.claims import ClaimScope
from otvp_agent.cli import DEFAULT_REGION, run_cli

logger = logging.getLogger("otvp.agent.aws_encryption")


# ── Collectors (LIVE boto3) ─────────────────────────────────────────


class RDSEncryptionCollector(Collector):
    """Collects encryption evidence from AWS RDS instances."""
    domain = "data_protection.encryption.at_rest"
    source_type = "cloud_api"
    provider = "aws"

    async def collect(self, context: CollectionContext) -> list[Evidence]:
        region = context.region or DEFAULT_REGION
        rds = boto3.client("rds", region_name=region)
        evidence_items = []

        paginator = rds.get_paginator("describe_db_instances")
        for page in paginator.paginate():
            for db in page["DBInstances"]:
                evidence_items.append(
                    self.observe(
                        resource=db["DBInstanceArn"],
                        property="StorageEncrypted",
                        value=db["StorageEncrypted"],
                        expected=True,
                        metadata={
                            "engine": db["Engine"],
                            "engine_version": db["EngineVersion"],
                            "kms_key_id": db.get("KmsKeyId"),
                            "instance_class": db["DBInstanceClass"],
                            "instance_id": db["DBInstanceIdentifier"],
                            "multi_az": db.get("MultiAZ", False),
                        },
                        api="rds:DescribeDBInstances",
                        region=region,
                    )
                )
        return evidence_items


class S3EncryptionCollector(Collector):
    """Collects encryption evidence from AWS S3 buckets."""
    domain = "data_protection.encryption.at_rest"
    source_type = "cloud_api"
    provider = "aws"

    def _unable_to_assess(self, bucket_name: str, region: str, error: str) -> Evidence:
        """Fail-closed evidence for a bucket we couldn't evaluate (e.g. AccessDenied).

        Per the project rule, an inaccessible resource is reported as
        "unable to assess" — never silently dropped (which would shrink the
        population and inflate compliance) and never counted as a pass.
        """
        return self.observe(
            resource=f"arn:aws:s3:::{bucket_name}",
            property="ServerSideEncryption",
            value=False,  # fail closed: an un-assessable bucket is not compliant
            expected=True,
            metadata={"bucket_name": bucket_name, "algorithm": "unknown",
                      "assessable": False, "error": error},
            api="s3:GetBucketEncryption",
            region=region,
        )

    async def collect(self, context: CollectionContext) -> list[Evidence]:
        region = context.region or DEFAULT_REGION
        s3 = boto3.client("s3", region_name=region)
        evidence_items = []

        buckets = s3.list_buckets().get("Buckets", [])
        for bucket in buckets:
            bucket_name = bucket["Name"]

            # Check bucket location to filter by region. S3 buckets are global, so
            # this best-effort filter scopes the scan to `region`; a bucket homed
            # in another region is intentionally skipped by this runner.
            try:
                loc = s3.get_bucket_location(Bucket=bucket_name)
                bucket_region = loc.get("LocationConstraint") or "us-east-1"
                if bucket_region != region:
                    continue
            except Exception as e:
                # Can't determine region — surface it as unable-to-assess rather
                # than silently dropping it from the population.
                logger.warning(f"Could not get location for {bucket_name}: {e}")
                evidence_items.append(self._unable_to_assess(bucket_name, region, f"location: {e}"))
                continue

            # Get encryption config
            try:
                enc = s3.get_bucket_encryption(Bucket=bucket_name)
                rules = enc.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
                if rules:
                    algo = rules[0].get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm", "None")
                    kms_key = rules[0].get("ApplyServerSideEncryptionByDefault", {}).get("KMSMasterKeyID")
                    bucket_key = rules[0].get("BucketKeyEnabled", False)
                    is_kms = algo == "aws:kms"
                else:
                    algo = "None"
                    kms_key = None
                    bucket_key = False
                    is_kms = False

                # Any default SSE (AES256/SSE-S3 or aws:kms) counts as encrypted
                # at rest, consistent with the RDS/EBS collectors. KMS-vs-SSE-S3
                # is retained in metadata for callers that require KMS.
                is_encrypted = algo != "None"

                evidence_items.append(
                    self.observe(
                        resource=f"arn:aws:s3:::{bucket_name}",
                        property="ServerSideEncryption",
                        value=is_encrypted,  # True = any SSE; see is_kms in metadata
                        expected=True,
                        metadata={
                            "bucket_name": bucket_name,
                            "algorithm": algo,
                            "kms_key_id": kms_key,
                            "bucket_key_enabled": bucket_key,
                            "is_kms": is_kms,
                        },
                        api="s3:GetBucketEncryption",
                        region=region,
                    )
                )
            except s3.exceptions.ClientError as e:
                if "ServerSideEncryptionConfigurationNotFoundError" in str(e):
                    evidence_items.append(
                        self.observe(
                            resource=f"arn:aws:s3:::{bucket_name}",
                            property="ServerSideEncryption",
                            value=False,
                            expected=True,
                            metadata={"bucket_name": bucket_name, "algorithm": "None"},
                            api="s3:GetBucketEncryption",
                            region=region,
                        )
                    )
                else:
                    # e.g. AccessDenied — unable to assess, fail closed (not a pass).
                    logger.warning(f"Error checking encryption for {bucket_name}: {e}")
                    evidence_items.append(self._unable_to_assess(bucket_name, region, str(e)))

        return evidence_items


class EBSEncryptionCollector(Collector):
    """Collects encryption evidence from AWS EBS volumes."""
    domain = "data_protection.encryption.at_rest"
    source_type = "cloud_api"
    provider = "aws"

    async def collect(self, context: CollectionContext) -> list[Evidence]:
        region = context.region or DEFAULT_REGION
        ec2 = boto3.client("ec2", region_name=region)
        # Resolve the account ID once, not once per volume.
        account_id = boto3.client("sts").get_caller_identity()["Account"]
        evidence_items = []

        paginator = ec2.get_paginator("describe_volumes")
        for page in paginator.paginate():
            for vol in page["Volumes"]:
                evidence_items.append(
                    self.observe(
                        resource=f"arn:aws:ec2:{region}:{account_id}:volume/{vol['VolumeId']}",
                        property="Encrypted",
                        value=vol["Encrypted"],
                        expected=True,
                        metadata={
                            "volume_id": vol["VolumeId"],
                            "size_gb": vol["Size"],
                            "volume_type": vol["VolumeType"],
                            "kms_key_id": vol.get("KmsKeyId"),
                            "state": vol["State"],
                            "availability_zone": vol["AvailabilityZone"],
                        },
                        api="ec2:DescribeVolumes",
                        region=region,
                    )
                )
        return evidence_items


# ── Evaluator ───────────────────────────────────────────────────────


class EncryptionAtRestEvaluator(BooleanEvaluator):
    domain = "data_protection.encryption.at_rest"
    assertion = "All production storage resources are encrypted at rest"
    property_name = "encryption_enabled"
    expected_value = True


# ── Composite Agent ─────────────────────────────────────────────────


class AWSEncryptionAgent:
    def __init__(self, agent: Agent, region: str = DEFAULT_REGION) -> None:
        self.agent = agent
        self.region = region
        self.collectors = [
            RDSEncryptionCollector(),
            S3EncryptionCollector(),
            EBSEncryptionCollector(),
        ]
        self.evaluator = EncryptionAtRestEvaluator()

    @classmethod
    def create(cls, region: str = DEFAULT_REGION) -> AWSEncryptionAgent:
        keys = KeyPair.default()
        config = AgentConfig(
            agent_id="aws-encryption-agent-v1",
            vendor="OTVP Reference / Killswitch Advisory",
            version="1.0.0",
            key_pair=keys,
            domains=[Domain.ENCRYPTION_AT_REST],
        )
        agent = Agent(config)
        return cls(agent=agent, region=region)

    async def run(self, subject: str = "killswitch-advisory",
                  relying_party: str | None = None,
                  environment: str = "production") -> None:
        ctx = CollectionContext(environment=environment, region=self.region)

        print("=" * 70)
        print("  OTVP Reference Agent: AWS Encryption at Rest")
        print(f"  Region: {self.region}")
        print(f"  Subject: {subject}")
        print("=" * 70)
        print()

        # 1. Collect
        all_evidence: list[Evidence] = []
        for collector in self.collectors:
            items = await collector.collect(ctx)
            all_evidence.extend(items)
            print(f"  ✓ Collected {len(items)} items from {collector.__class__.__name__}")

        print(f"\n  Total evidence: {len(all_evidence)}")
        print()

        # 2. Sign and store
        signed_refs = []
        for ev in all_evidence:
            signed = self.agent.sign_evidence(ev)
            signed_refs.append(signed.evidence_id)

        # 3. Evaluate
        result = await self.evaluator.evaluate(all_evidence)
        print(f"  Evaluation: {result.result.value}")
        print(f"  Confidence: {result.confidence:.0%}")
        print(f"  Assessment: {result.assessment}")
        if result.caveats:
            for c in result.caveats:
                print(f"  ⚠ Caveat: {c}")
        print()

        # 4. Create signed claim
        claim = self.agent.create_claim(
            domain="data_protection.encryption.at_rest",
            assertion=self.evaluator.assertion,
            result=result.result,
            confidence=result.confidence,
            evidence_refs=signed_refs,
            opinion=result.assessment,
            caveats=result.caveats,
            scope=ClaimScope(
                environment=environment,
                services=["RDS", "S3", "EBS"],
                regions=[self.region],
            ),
        )

        # 5. Build envelope
        envelope = self.agent.build_envelope(
            claims=[claim],
            subject=subject,
            relying_party=relying_party,
        )

        # 6. Output
        print("─" * 70)
        print(envelope.summary())
        print()

        # 7. Verification
        print("─" * 70)
        print("Verification:")
        print(f"  Envelope signature valid: {self.agent.verify_envelope(envelope)}")
        for c in envelope.claims:
            print(f"  Claim [{c.claim_id}] signature valid: {self.agent.verify_claim(c)}")
        print(f"  Evidence store size: {self.agent.evidence_store.size}")
        print(f"  Merkle root: {self.agent.evidence_store.root_hash}")
        print()

        # Verify individual evidence proofs
        store = self.agent.evidence_store
        for i in range(min(3, store.size)):
            proof = store.get_proof(i)
            print(f"  Evidence [{i}] Merkle proof valid: {proof.verify()}")
        print()

        # 8. Full JSON envelope
        print("─" * 70)
        print("Full Trust Envelope (JSON):")
        print("─" * 70)
        print(envelope.to_json(indent=2))

        # 9. Save envelope to file
        output_path = f"trust_envelope_{subject}.json"
        with open(output_path, "w") as f:
            f.write(envelope.to_json(indent=2))
        print(f"\n  ✓ Envelope saved to: {output_path}")


# ── CLI ─────────────────────────────────────────────────────────────


def main():
    run_cli(AWSEncryptionAgent, "OTVP AWS Encryption Agent")


if __name__ == "__main__":
    main()
