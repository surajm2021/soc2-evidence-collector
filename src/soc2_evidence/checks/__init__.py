from soc2_evidence.checks import (
    cloudtrail,
    credentials,
    data_protection,
    iam,
    regional,
    s3,
    securityhub,
)

ALL_CHECKS = {
    iam.CHECK_ID: iam.console_users_have_mfa,
    credentials.ROOT_CHECK_ID: credentials.root_account_secured,
    credentials.KEY_AGE_CHECK_ID: credentials.access_keys_rotated,
    cloudtrail.CHECK_ID: cloudtrail.multi_region_trail_logging,
    s3.CHECK_ID: s3.buckets_encrypted_and_private,
    regional.GUARDDUTY_CHECK_ID: regional.guardduty_enabled,
    regional.CONFIG_CHECK_ID: regional.config_recording,
    regional.EBS_CHECK_ID: regional.ebs_default_encryption,
    data_protection.KMS_CHECK_ID: data_protection.kms_key_rotation,
    data_protection.RDS_CHECK_ID: data_protection.rds_encryption_backups,
    securityhub.CHECK_ID: securityhub.securityhub_standards,
}

__all__ = ["ALL_CHECKS"]
